package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/model"
)

func tailscaleBinary(configured string) (string, error) {
	const app = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
	candidates := []string{"/usr/bin/tailscale", "/usr/local/bin/tailscale"}
	if configured != "" {
		candidates = []string{configured}
	} else if runtime.GOOS == "darwin" {
		candidates = append([]string{app}, candidates...)
	}
	for _, path := range candidates {
		if os.Geteuid() == 0 && !filepath.IsAbs(path) {
			continue
		}
		bin, err := exec.LookPath(path)
		if err != nil {
			continue
		}
		if os.Geteuid() == 0 && (runtime.GOOS != "darwin" || bin != app) {
			bin, err = filepath.EvalSymlinks(bin)
			if err != nil || !trustedTailscalePath(bin) {
				continue
			}
		}
		return bin, nil
	}
	return "", errors.New("no trusted Tailscale executable found")
}

func trustedTailscalePath(bin string) bool {
	for path := bin; ; path = filepath.Dir(path) {
		fi, err := os.Stat(path)
		if err != nil || (path == bin && !fi.Mode().IsRegular()) || fi.Mode().Perm()&0o022 != 0 {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return false
		}
		if path == filepath.Dir(path) {
			return true
		}
	}
}

const tailscaleDarwinGroupContainer = "Library/Group Containers/io.tailscale.ipn.macos"

func tailscaleEnv(goos string, baseEnv []string, usersDir string) []string {
	env := make([]string, 0, len(baseEnv)+2)
	hasHome := false
	hasBeCLI := false
	for _, kv := range baseEnv {
		if strings.HasPrefix(kv, "HOME=") && len(kv) > len("HOME=") {
			hasHome = true
		}
		if strings.HasPrefix(kv, "TAILSCALE_BE_CLI=") {
			hasBeCLI = true
			env = append(env, "TAILSCALE_BE_CLI=1")
			continue
		}
		env = append(env, kv)
	}
	if !hasBeCLI {
		env = append(env, "TAILSCALE_BE_CLI=1")
	}
	if goos == "darwin" && !hasHome {
		if home := discoverDarwinTailscaleHome(usersDir); home != "" {
			env = append(env, "HOME="+home)
		}
	}
	return env
}

// discoverDarwinTailscaleHome finds a macOS user home containing Tailscale's
// App Group container when running headless as root (e.g. LaunchDaemon with no HOME).
func discoverDarwinTailscaleHome(usersDir string) string {
	// 1. Prefer the active console user if they have a Tailscale group container.
	if fi, err := os.Stat("/dev/console"); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			if u, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10)); err == nil && u.HomeDir != "" {
				if _, err := os.Stat(filepath.Join(u.HomeDir, tailscaleDarwinGroupContainer)); err == nil {
					return u.HomeDir
				}
			}
		}
	}
	// 2. Fall back to scanning /Users/* (works on headless Mac minis with no GUI login).
	if usersDir == "" {
		usersDir = "/Users"
	}
	entries, err := os.ReadDir(usersDir)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || entry.Name() == "Shared" {
			continue
		}
		candidate := filepath.Join(usersDir, entry.Name())
		if _, err := os.Stat(filepath.Join(candidate, tailscaleDarwinGroupContainer)); err == nil {
			return candidate
		}
	}
	return ""
}

func truncateSnippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		return s[:160] + "..."
	}
	return s
}

func FetchTailscalePeers(ctx context.Context, cfg config.Config) ([]model.Observation, error) {
	bin, err := tailscaleBinary(cfg.TailscaleCLIPath)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "status", "--json")
	cmd.Env = tailscaleEnv(runtime.GOOS, os.Environ(), "/Users")
	cmd.WaitDelay = 250 * time.Millisecond
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		if msg := truncateSnippet(stderr.Bytes()); msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		if msg := truncateSnippet(raw); msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return ParseTailscaleStatus(raw, time.Now())
}

type tailscalePeer struct {
	ID, HostName, DNSName, OS string
	Online                    bool
	TailscaleIPs              []string
}

func ParseTailscaleStatus(raw []byte, now time.Time) ([]model.Observation, error) {
	var status struct {
		BackendState string
		Self         *tailscalePeer
		Peer         map[string]tailscalePeer
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		if snippet := truncateSnippet(raw); snippet != "" {
			return nil, fmt.Errorf("%w (output: %q)", err, snippet)
		}
		return nil, err
	}
	if status.BackendState != "" && status.BackendState != "Running" {
		return nil, errors.New("inactive Tailscale backend")
	}
	if status.Self == nil && status.Peer == nil {
		return nil, errors.New("missing Tailscale status")
	}
	var out []model.Observation
	add := func(p tailscalePeer) error {
		if p.ID == "" {
			return errors.New("missing Tailscale peer ID")
		}
		hash := sha256.Sum256([]byte(p.ID))
		o := model.Observation{MAC: fmt.Sprintf("02:73:%02x:%02x:%02x:%02x", hash[0], hash[1], hash[2], hash[3]), Hostname: p.HostName, Vendor: "Tailscale", Interface: "tailscale", Source: "tailscale", SeenAt: now}
		if o.Hostname == "" {
			o.Hostname = strings.TrimSuffix(p.DNSName, ".")
		}
		if p.OS != "" {
			o.Vendor += " (" + p.OS + ")"
		}
		for _, rawIP := range p.TailscaleIPs {
			ip, err := netip.ParseAddr(rawIP)
			if err != nil {
				continue
			}
			if ip.Is4() && o.IP == "" {
				o.IP = ip.String()
			}
			if ip.Is6() && o.IPv6 == "" {
				o.IPv6 = ip.String()
			}
		}
		out = append(out, o)
		return nil
	}
	if status.Self != nil {
		if err := add(*status.Self); err != nil {
			return nil, err
		}
	}
	for _, p := range status.Peer {
		if p.Online {
			if err := add(p); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}
