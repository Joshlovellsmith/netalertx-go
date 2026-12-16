package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

// BackupTo writes a consistent, self-contained snapshot of the live database to dstPath
// using VACUUM INTO. dstPath must not exist (or be empty); the result is mode 0600.
func (s *Store) BackupTo(ctx context.Context, dstPath string) error {
	if dstPath == "" {
		return errors.New("store: empty backup path")
	}
	// Pre-create the file 0600 so the snapshot is never world-readable, even briefly.
	f, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("store: create backup file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("store: create backup file: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", dstPath); err != nil {
		_ = os.Remove(dstPath)
		return fmt.Errorf("store: backup: %w", err)
	}
	if err := os.Chmod(dstPath, 0o600); err != nil {
		return fmt.Errorf("store: restrict backup permissions: %w", err)
	}
	return nil
}

// BulkUpdateDevices applies upd to every device in macs in one transaction, with the same
// field rules as UpdateDevice. MACs are normalized; invalid and duplicate entries are skipped.
// It returns the number of device rows updated.
func (s *Store) BulkUpdateDevices(ctx context.Context, macs []string, upd model.DeviceUpdate) (int64, error) {
	sets, args, archive := deviceUpdateSets(upd)
	if len(sets) == 0 {
		return 0, nil
	}
	targets := make([]string, 0, len(macs))
	seen := make(map[string]struct{}, len(macs))
	for _, m := range macs {
		n := model.NormalizeMAC(m)
		if n == "" {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		targets = append(targets, n)
	}
	if len(targets) == 0 {
		return 0, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	//nolint:gosec // G202: static column assignments with bound ? parameters.
	stmt, err := tx.PrepareContext(ctx, "UPDATE devices SET "+strings.Join(sets, ", ")+" WHERE mac = ?")
	if err != nil {
		return 0, err
	}
	defer func() { _ = stmt.Close() }()

	now := time.Now().UTC()
	var total int64
	rowArgs := make([]any, len(args)+1)
	copy(rowArgs, args)
	for _, mac := range targets {
		rowArgs[len(args)] = mac
		res, err := stmt.ExecContext(ctx, rowArgs...)
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		if n == 0 {
			continue
		}
		total += n
		if archive {
			if err := closeOpenSession(ctx, tx, mac, now); err != nil {
				return 0, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return total, nil
}
