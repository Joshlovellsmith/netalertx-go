// Package store persists devices, events, sessions and presence history in SQLite.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
	// Register pure-Go SQLite driver for database/sql.
	_ "modernc.org/sqlite"
)

// defaultListLimit caps list queries when the caller passes a non-positive limit.
const defaultListLimit = 100

// maxListLimit is the hard upper bound for any single list query.
const maxListLimit = 10000

// Store wraps a SQLite database handle with typed accessors.
// db is the single-connection writer; rdb is a read-only pool (equal to db for :memory:).
type Store struct {
	db   *sql.DB
	rdb  *sql.DB
	path string
}

// DeviceFilter narrows ListDevices results; zero values mean "no filter".
type DeviceFilter struct {
	Status        string
	Query         string
	FavoritesOnly bool
	NewOnly       bool
	Archived      *bool
	RandomMACOnly bool
}

const schema = `
CREATE TABLE IF NOT EXISTS devices (
	mac           TEXT PRIMARY KEY,
	name          TEXT NOT NULL DEFAULT '',
	custom_name   TEXT NOT NULL DEFAULT '',
	owner         TEXT NOT NULL DEFAULT '',
	type          TEXT NOT NULL DEFAULT '',
	vendor        TEXT NOT NULL DEFAULT '',
	last_ip       TEXT NOT NULL DEFAULT '',
	ipv6          TEXT NOT NULL DEFAULT '',
	interface     TEXT NOT NULL DEFAULT '',
	first_seen    INTEGER NOT NULL DEFAULT 0,
	last_seen     INTEGER NOT NULL DEFAULT 0,
	status        TEXT NOT NULL DEFAULT 'offline',
	is_new        INTEGER NOT NULL DEFAULT 0,
	is_favorite   INTEGER NOT NULL DEFAULT 0,
	is_archived   INTEGER NOT NULL DEFAULT 0,
	is_random_mac INTEGER NOT NULL DEFAULT 0,
	alert_events  INTEGER NOT NULL DEFAULT 0,
	alert_down    INTEGER NOT NULL DEFAULT 0,
	static_ip     INTEGER NOT NULL DEFAULT 0,
	comments      TEXT NOT NULL DEFAULT '',
	source        TEXT NOT NULL DEFAULT '',
	hostname_dns  TEXT NOT NULL DEFAULT '',
	hostname_mdns TEXT NOT NULL DEFAULT '',
	hostname_nbns TEXT NOT NULL DEFAULT '',
	open_ports    TEXT NOT NULL DEFAULT '',
	missed_scans  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen DESC);

CREATE TABLE IF NOT EXISTS events (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	mac         TEXT NOT NULL,
	device_name TEXT NOT NULL DEFAULT '',
	ip          TEXT NOT NULL DEFAULT '',
	type        TEXT NOT NULL,
	details     TEXT NOT NULL DEFAULT '',
	timestamp   INTEGER NOT NULL,
	pending     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_mac ON events(mac, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_ts_id ON events(timestamp DESC, id DESC);

CREATE TABLE IF NOT EXISTS sessions (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	mac        TEXT NOT NULL,
	ip         TEXT NOT NULL DEFAULT '',
	started_at INTEGER NOT NULL,
	ended_at   INTEGER,
	duration_s INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_mac ON sessions(mac, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_started ON sessions(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_mac_start_id ON sessions(mac, started_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_open ON sessions(mac) WHERE ended_at IS NULL;

CREATE TABLE IF NOT EXISTS online_history (
	timestamp INTEGER PRIMARY KEY,
	online    INTEGER NOT NULL DEFAULT 0,
	offline   INTEGER NOT NULL DEFAULT 0,
	down      INTEGER NOT NULL DEFAULT 0,
	archived  INTEGER NOT NULL DEFAULT 0,
	total     INTEGER NOT NULL DEFAULT 0
);
`

const pragmas = "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_pragma=temp_store(MEMORY)"

// readPragmas configures read-only pool connections (SQLite URI mode=ro plus driver pragmas).
const readPragmas = "?mode=ro&_pragma=busy_timeout(5000)&_pragma=temp_store(MEMORY)"

// maxReadConns bounds the read-only connection pool.
const maxReadConns = 8

// openReadPool opens a read-only connection pool on the existing database file at dbPath.
func openReadPool(ctx context.Context, dbPath string) (*sql.DB, error) {
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, err
	}
	// A "file:" URI is required for SQLite to honor mode=ro; url.URL escapes the path.
	dsn := (&url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}).String() + readPragmas
	rdb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	rdb.SetMaxOpenConns(maxReadConns)
	rdb.SetMaxIdleConns(maxReadConns)
	rdb.SetConnMaxLifetime(0)
	if err := rdb.PingContext(ctx); err != nil {
		_ = rdb.Close()
		return nil, err
	}
	return rdb, nil
}

// Open opens (creating if needed) the SQLite database at dbPath and migrates its schema.
func Open(dbPath string) (*Store, error) {
	if dbPath == "" {
		return nil, errors.New("store: empty database path")
	}
	if dir := filepath.Dir(dbPath); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("store: create data dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", dbPath+pragmas)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	// A single connection serializes writers.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: connect: %w", err)
	}
	if dbPath != ":memory:" {
		if err := os.Chmod(dbPath, 0o600); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: restrict permissions: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx, schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: migrate: %w", err)
	}
	rdb := db
	if dbPath != ":memory:" {
		if rdb, err = openReadPool(ctx, dbPath); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: open read pool: %w", err)
		}
	}
	return &Store{db: db, rdb: rdb, path: dbPath}, nil
}

// Close releases the writer handle and, when separate, the read-only pool.
func (s *Store) Close() error {
	var rerr error
	if s.rdb != nil && s.rdb != s.db {
		rerr = s.rdb.Close()
	}
	return errors.Join(rerr, s.db.Close())
}

// DBSizeBytes returns the on-disk size of the database plus its WAL and shared-memory files.
func (s *Store) DBSizeBytes() int64 {
	var total int64
	for _, p := range []string{s.path, s.path + "-wal", s.path + "-shm"} {
		if fi, err := os.Stat(p); err == nil {
			total += fi.Size()
		}
	}
	return total
}

// toMillis converts a time to Unix milliseconds, mapping the zero time to 0.
func toMillis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// fromMillis converts Unix milliseconds to a UTC time, mapping 0 to the zero time.
func fromMillis(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

// clampLimit applies the default and maximum bounds to a caller-supplied limit.
func clampLimit(limit int) int {
	if limit <= 0 {
		return defaultListLimit
	}
	if limit > maxListLimit {
		return maxListLimit
	}
	return limit
}

// escapeLike escapes LIKE wildcards so user input matches literally (used with ESCAPE '\').
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

const deviceColumns = `mac, name, custom_name, owner, type, vendor, last_ip, ipv6, interface,
	first_seen, last_seen, status, is_new, is_favorite, is_archived, is_random_mac,
	alert_events, alert_down, static_ip, comments, source, hostname_dns, hostname_mdns,
	hostname_nbns, open_ports, missed_scans`

// rowScanner abstracts *sql.Row and *sql.Rows for scanDevice.
type rowScanner interface {
	Scan(dest ...any) error
}

// scanDevice reads one devices row in deviceColumns order.
func scanDevice(r rowScanner) (model.Device, error) {
	var d model.Device
	var first, last int64
	var status string
	err := r.Scan(&d.MAC, &d.Name, &d.CustomName, &d.Owner, &d.Type, &d.Vendor, &d.LastIP,
		&d.IPv6, &d.Interface, &first, &last, &status, &d.IsNew, &d.IsFavorite, &d.IsArchived,
		&d.IsRandomMAC, &d.AlertEvents, &d.AlertDown, &d.StaticIP, &d.Comments, &d.Source,
		&d.HostnameDNS, &d.HostnameMDNS, &d.HostnameNBNS, &d.OpenPorts, &d.MissedScans)
	if err != nil {
		return d, err
	}
	d.FirstSeen = fromMillis(first)
	d.LastSeen = fromMillis(last)
	d.Status = model.DeviceStatus(status)
	return d, nil
}

// ListDevices returns devices matching filter, most recently seen first.
func (s *Store) ListDevices(ctx context.Context, filter DeviceFilter) ([]model.Device, error) {
	var where []string
	var args []any
	if st := strings.ToLower(strings.TrimSpace(filter.Status)); st != "" && st != "all" {
		where = append(where, "status = ?")
		args = append(args, st)
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		// SQLite LIKE is case-insensitive for ASCII, so no lower() (which defeats speed) is needed.
		like := "%" + escapeLike(q) + "%"
		cols := []string{"mac", "name", "custom_name", "owner", "type", "vendor", "last_ip", "ipv6",
			"hostname_dns", "hostname_mdns", "hostname_nbns", "comments"}
		parts := make([]string, len(cols))
		for i, c := range cols {
			parts[i] = c + ` LIKE ? ESCAPE '\'`
			args = append(args, like)
		}
		where = append(where, "("+strings.Join(parts, " OR ")+")")
	}
	if filter.FavoritesOnly {
		where = append(where, "is_favorite = 1")
	}
	if filter.NewOnly {
		where = append(where, "is_new = 1")
	}
	if filter.Archived != nil {
		where = append(where, "is_archived = ?")
		args = append(args, *filter.Archived)
	}
	if filter.RandomMACOnly {
		where = append(where, "is_random_mac = 1")
	}
	q := "SELECT " + deviceColumns + " FROM devices"
	if len(where) > 0 {
		//nolint:gosec // G202: static column predicates with bound ? parameters.
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY last_seen DESC, mac ASC"

	rows, err := s.rdb.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []model.Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDevice returns the device with mac, or sql.ErrNoRows if it does not exist.
func (s *Store) GetDevice(ctx context.Context, mac string) (*model.Device, error) {
	row := s.rdb.QueryRowContext(ctx, "SELECT "+deviceColumns+" FROM devices WHERE mac = ?", mac)
	d, err := scanDevice(row)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

const insertDevice = `INSERT INTO devices (` + deviceColumns + `)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`

type executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// UpsertDevice inserts d or replaces every field of the existing row, keeping the earliest first_seen.
func (s *Store) UpsertDevice(ctx context.Context, d model.Device) error {
	if d.MAC == "" {
		return errors.New("store: device MAC is required")
	}
	if d.Status == "" {
		d.Status = model.StatusOffline
	}
	_, err := s.db.ExecContext(ctx, insertDevice+`
		ON CONFLICT(mac) DO UPDATE SET
			name=excluded.name, custom_name=excluded.custom_name, owner=excluded.owner,
			type=excluded.type, vendor=excluded.vendor, last_ip=excluded.last_ip,
			ipv6=excluded.ipv6, interface=excluded.interface,
			first_seen=CASE
				WHEN devices.first_seen = 0 THEN excluded.first_seen
				WHEN excluded.first_seen = 0 THEN devices.first_seen
				ELSE min(devices.first_seen, excluded.first_seen) END,
			last_seen=excluded.last_seen, status=excluded.status, is_new=excluded.is_new,
			is_favorite=excluded.is_favorite, is_archived=excluded.is_archived,
			is_random_mac=excluded.is_random_mac, alert_events=excluded.alert_events,
			alert_down=excluded.alert_down, static_ip=excluded.static_ip,
			comments=excluded.comments, source=excluded.source,
			hostname_dns=excluded.hostname_dns, hostname_mdns=excluded.hostname_mdns,
			hostname_nbns=excluded.hostname_nbns, open_ports=excluded.open_ports,
			missed_scans=excluded.missed_scans`, deviceArgs(d)...)
	return err
}

func deviceArgs(d model.Device) []any {
	return []any{d.MAC, d.Name, d.CustomName, d.Owner, d.Type, d.Vendor, d.LastIP, d.IPv6, d.Interface,
		toMillis(d.FirstSeen), toMillis(d.LastSeen), string(d.Status), d.IsNew, d.IsFavorite,
		d.IsArchived, d.IsRandomMAC, d.AlertEvents, d.AlertDown, d.StaticIP, d.Comments, d.Source,
		d.HostnameDNS, d.HostnameMDNS, d.HostnameNBNS, d.OpenPorts, d.MissedScans}
}

// ApplyPresenceTransition commits scanner-owned fields, session and events together.
// Archived rows and missed observations of deleted rows have no side effects.
func (s *Store) ApplyPresenceTransition(ctx context.Context, mac string, d model.Device, sessionAction string, events []model.Event, isObserved bool, now time.Time) ([]model.Event, error) {
	if mac == "" {
		return nil, errors.New("store: device MAC is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var res sql.Result
	if isObserved {
		d.MAC = mac
		res, err = tx.ExecContext(ctx, insertDevice+`
			ON CONFLICT(mac) DO UPDATE SET
			name=excluded.name, vendor=excluded.vendor, last_ip=excluded.last_ip,
			ipv6=excluded.ipv6, interface=excluded.interface, last_seen=excluded.last_seen,
			status=excluded.status, is_random_mac=excluded.is_random_mac, source=excluded.source,
			hostname_dns=excluded.hostname_dns, hostname_mdns=excluded.hostname_mdns,
			hostname_nbns=excluded.hostname_nbns, missed_scans=excluded.missed_scans
			WHERE devices.is_archived = 0`, deviceArgs(d)...)
	} else {
		res, err = tx.ExecContext(ctx, "UPDATE devices SET status=?, missed_scans=? WHERE mac=? AND is_archived=0", d.Status, d.MissedScans, mac)
	}
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return nil, err
	}
	switch sessionAction {
	case "open":
		err = openSession(ctx, tx, mac, d.LastIP, now)
	case "close":
		err = closeOpenSession(ctx, tx, mac, now)
	case "none", "":
	default:
		return nil, fmt.Errorf("store: invalid session action %q", sessionAction)
	}
	if err != nil {
		return nil, err
	}
	var committed []model.Event
	for _, ev := range events {
		ev.MAC = mac
		if ev.Timestamp.IsZero() {
			ev.Timestamp = now
		}
		ev.ID, err = insertEvent(ctx, tx, ev)
		if err != nil {
			return nil, err
		}
		committed = append(committed, ev)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return committed, nil
}

// UpdateDevice applies the non-nil fields of upd to mac and returns the updated device.
// It returns sql.ErrNoRows if the device does not exist.
func (s *Store) UpdateDevice(ctx context.Context, mac string, upd model.DeviceUpdate) (*model.Device, error) {
	sets, args, archive := deviceUpdateSets(upd)
	if len(sets) > 0 {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}
		defer func() { _ = tx.Rollback() }()
		args = append(args, mac)
		//nolint:gosec // G202: static column assignments with bound ? parameters.
		res, err := tx.ExecContext(ctx, "UPDATE devices SET "+strings.Join(sets, ", ")+" WHERE mac = ?", args...)
		if err != nil {
			return nil, err
		}
		if n, err := res.RowsAffected(); err == nil && n == 0 {
			return nil, sql.ErrNoRows
		}
		if archive {
			if err := closeOpenSession(ctx, tx, mac, time.Now()); err != nil {
				return nil, err
			}
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
	}
	return s.GetDevice(ctx, mac)
}

// deviceUpdateSets builds the SET clauses and bound args for upd's non-nil fields.
// archive reports whether upd archives the device, which also resets its presence state.
func deviceUpdateSets(upd model.DeviceUpdate) (sets []string, args []any, archive bool) {
	addStr := func(col string, v *string) {
		if v != nil {
			sets = append(sets, col+" = ?")
			args = append(args, *v)
		}
	}
	addBool := func(col string, v *bool) {
		if v != nil {
			sets = append(sets, col+" = ?")
			args = append(args, *v)
		}
	}
	addStr("custom_name", upd.CustomName)
	addStr("owner", upd.Owner)
	addStr("type", upd.Type)
	addStr("comments", upd.Comments)
	addBool("is_favorite", upd.IsFavorite)
	addBool("is_archived", upd.IsArchived)
	addBool("is_new", upd.IsNew)
	addBool("alert_events", upd.AlertEvents)
	addBool("alert_down", upd.AlertDown)
	addBool("static_ip", upd.StaticIP)
	archive = upd.IsArchived != nil && *upd.IsArchived
	if archive {
		sets = append(sets, "status = 'offline'", "missed_scans = 0")
	}
	return sets, args, archive
}

// DeleteDevice removes the device and its events and sessions; sql.ErrNoRows if it does not exist.
func (s *Store) DeleteDevice(ctx context.Context, mac string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, "DELETE FROM devices WHERE mac = ?", mac)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM events WHERE mac = ?", mac); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE mac = ?", mac); err != nil {
		return err
	}
	return tx.Commit()
}

// ListAllDevicesMap returns every device keyed by MAC, for scan reconciliation.
func (s *Store) ListAllDevicesMap(ctx context.Context) (map[string]model.Device, error) {
	rows, err := s.rdb.QueryContext(ctx, "SELECT "+deviceColumns+" FROM devices")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]model.Device)
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out[d.MAC] = d
	}
	return out, rows.Err()
}

// InsertEvent stores ev (timestamp defaults to now) and returns its new ID.
func (s *Store) InsertEvent(ctx context.Context, ev model.Event) (int64, error) {
	return insertEvent(ctx, s.db, ev)
}

func insertEvent(ctx context.Context, db executor, ev model.Event) (int64, error) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	res, err := db.ExecContext(ctx, `INSERT INTO events (mac, device_name, ip, type, details, timestamp, pending)
		VALUES (?,?,?,?,?,?,?)`,
		ev.MAC, ev.DeviceName, ev.IP, string(ev.Type), ev.Details, toMillis(ev.Timestamp), ev.Pending)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListEvents returns the newest events, optionally filtered by mac and event type.
func (s *Store) ListEvents(ctx context.Context, mac string, eventType string, limit int) ([]model.Event, error) {
	var where []string
	var args []any
	if mac != "" {
		where = append(where, "mac = ?")
		args = append(args, mac)
	}
	if eventType != "" {
		where = append(where, "type = ?")
		args = append(args, eventType)
	}
	q := "SELECT id, mac, device_name, ip, type, details, timestamp, pending FROM events"
	if len(where) > 0 {
		//nolint:gosec // G202: static column predicates with bound ? parameters.
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY timestamp DESC, id DESC LIMIT ?"
	args = append(args, clampLimit(limit))

	rows, err := s.rdb.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []model.Event{}
	for rows.Next() {
		var ev model.Event
		var typ string
		var ts int64
		if err := rows.Scan(&ev.ID, &ev.MAC, &ev.DeviceName, &ev.IP, &typ, &ev.Details, &ts, &ev.Pending); err != nil {
			return nil, err
		}
		ev.Type = model.EventType(typ)
		ev.Timestamp = fromMillis(ts)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// OpenSession starts a session for mac unless one is already open (idempotent).
func (s *Store) OpenSession(ctx context.Context, mac, ip string, startedAt time.Time) error {
	return openSession(ctx, s.db, mac, ip, startedAt)
}

func openSession(ctx context.Context, db executor, mac, ip string, startedAt time.Time) error {
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	}
	_, err := db.ExecContext(ctx, `INSERT INTO sessions (mac, ip, started_at)
		SELECT ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM sessions WHERE mac = ? AND ended_at IS NULL)`,
		mac, ip, toMillis(startedAt), mac)
	return err
}

// CloseOpenSession ends any open session for mac at endedAt and records its duration.
func (s *Store) CloseOpenSession(ctx context.Context, mac string, endedAt time.Time) error {
	return closeOpenSession(ctx, s.db, mac, endedAt)
}

func closeOpenSession(ctx context.Context, db executor, mac string, endedAt time.Time) error {
	if endedAt.IsZero() {
		endedAt = time.Now().UTC()
	}
	end := toMillis(endedAt)
	_, err := db.ExecContext(ctx, `UPDATE sessions
		SET ended_at = max(?, started_at), duration_s = max(0, (? - started_at) / 1000)
		WHERE mac = ? AND ended_at IS NULL`, end, end, mac)
	return err
}

// ListSessions returns the newest sessions (all devices if mac is empty); open sessions report elapsed time.
func (s *Store) ListSessions(ctx context.Context, mac string, limit int) ([]model.Session, error) {
	q := "SELECT id, mac, ip, started_at, ended_at, duration_s FROM sessions"
	var args []any
	if mac != "" {
		q += " WHERE mac = ?"
		args = append(args, mac)
	}
	q += " ORDER BY started_at DESC, id DESC LIMIT ?"
	args = append(args, clampLimit(limit))

	rows, err := s.rdb.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	now := time.Now().UTC()
	out := []model.Session{}
	for rows.Next() {
		var ss model.Session
		var started int64
		var ended sql.NullInt64
		if err := rows.Scan(&ss.ID, &ss.MAC, &ss.IP, &started, &ended, &ss.DurationS); err != nil {
			return nil, err
		}
		ss.StartedAt = fromMillis(started)
		if ended.Valid {
			t := fromMillis(ended.Int64)
			ss.EndedAt = &t
		} else if d := now.Sub(ss.StartedAt); d > 0 {
			ss.DurationS = int64(d / time.Second)
		}
		out = append(out, ss)
	}
	return out, rows.Err()
}

// RecordOnlineHistory stores a presence snapshot, replacing any point at the same millisecond.
func (s *Store) RecordOnlineHistory(ctx context.Context, pt model.OnlineHistoryPoint) error {
	if pt.Timestamp.IsZero() {
		pt.Timestamp = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO online_history
		(timestamp, online, offline, down, archived, total) VALUES (?,?,?,?,?,?)`,
		toMillis(pt.Timestamp), pt.Online, pt.Offline, pt.Down, pt.Archived, pt.Total)
	return err
}

// ListOnlineHistory returns snapshots at or after since in ascending time order.
// When more than limit points match, the most recent limit points are returned.
func (s *Store) ListOnlineHistory(ctx context.Context, since time.Time, limit int) ([]model.OnlineHistoryPoint, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT timestamp, online, offline, down, archived, total FROM (
		SELECT * FROM online_history WHERE timestamp >= ? ORDER BY timestamp DESC LIMIT ?
	) ORDER BY timestamp ASC`, toMillis(since), clampLimit(limit))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []model.OnlineHistoryPoint{}
	for rows.Next() {
		var p model.OnlineHistoryPoint
		var ts int64
		if err := rows.Scan(&ts, &p.Online, &p.Offline, &p.Down, &p.Archived, &p.Total); err != nil {
			return nil, err
		}
		p.Timestamp = fromMillis(ts)
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetDashboardStats counts devices by state; status counts and Total exclude archived devices.
// Scan runtime fields (ScanRunning, LastScanMS) are left for the scanner to fill in.
func (s *Store) GetDashboardStats(ctx context.Context) (model.DashboardStats, error) {
	var st model.DashboardStats
	err := s.rdb.QueryRowContext(ctx, `SELECT
		coalesce(sum(is_archived = 0), 0),
		coalesce(sum(is_archived = 0 AND status = 'online'), 0),
		coalesce(sum(is_archived = 0 AND status = 'offline'), 0),
		coalesce(sum(is_archived = 0 AND status = 'down'), 0),
		coalesce(sum(is_archived = 0 AND is_new = 1), 0),
		coalesce(sum(is_favorite = 1), 0),
		coalesce(sum(is_archived = 1), 0),
		coalesce(sum(is_archived = 0 AND is_random_mac = 1), 0)
		FROM devices`).Scan(&st.Total, &st.Online, &st.Offline, &st.Down, &st.NewDevices,
		&st.Favorites, &st.Archived, &st.RandomMACs)
	if err != nil {
		return st, err
	}
	var last int64
	if err := s.rdb.QueryRowContext(ctx,
		"SELECT coalesce(max(timestamp), 0), count(*) FROM online_history").Scan(&last, &st.ScanCount); err != nil {
		return st, err
	}
	st.LastScanAt = fromMillis(last)
	return st, nil
}

// PruneOldData deletes events and closed sessions older than eventDays and history older
// than historyDays. A non-positive day count disables that part of the prune.
func (s *Store) PruneOldData(ctx context.Context, eventDays, historyDays int) error {
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if eventDays > 0 {
		cutoff := now.AddDate(0, 0, -eventDays).UnixMilli()
		if _, err := tx.ExecContext(ctx, "DELETE FROM events WHERE timestamp < ?", cutoff); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM sessions WHERE ended_at IS NOT NULL AND ended_at < ?", cutoff); err != nil {
			return err
		}
	}
	if historyDays > 0 {
		cutoff := now.AddDate(0, 0, -historyDays).UnixMilli()
		if _, err := tx.ExecContext(ctx, "DELETE FROM online_history WHERE timestamp < ?", cutoff); err != nil {
			return err
		}
	}
	return tx.Commit()
}
