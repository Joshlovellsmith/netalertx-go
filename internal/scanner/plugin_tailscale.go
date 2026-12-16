package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

func FetchTailscalePeers(ctx context.Context, cfg config.Config) ([]model.Observation, error) {
	bin, err := tailscaleBinary(cfg.TailscaleCLIPath)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "status", "--json")
	cmd.WaitDelay = 250 * time.Millisecond
	raw, err := cmd.Output()
	if err != nil {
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
