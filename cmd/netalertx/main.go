package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"github.com/Joshlovellsmith/netalertx-go/internal/api"
	"github.com/Joshlovellsmith/netalertx-go/internal/cli"
	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/notify"
	"github.com/Joshlovellsmith/netalertx-go/internal/oui"
	"github.com/Joshlovellsmith/netalertx-go/internal/scanner"
	"github.com/Joshlovellsmith/netalertx-go/internal/store"
	"github.com/Joshlovellsmith/netalertx-go/internal/web"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	if len(os.Args) > 1 && cli.IsSubcommand(os.Args[1]) {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		return cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	}

	var (
		configPath = flag.String("config", "", "path to config.json (default: OS data dir)")
		listen     = flag.String("listen", "", "override listen address (e.g. 127.0.0.1 or 0.0.0.0)")
		port       = flag.Int("port", 0, "override HTTP port (default 20211)")
		scanOnce   = flag.Bool("scan-once", false, "run a single scan and exit")
	)
	flag.Parse()

	cfgMgr, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	cfg := cfgMgr.Get()
	if *listen != "" {
		cfg.ListenAddr = *listen
	}
	if *port > 0 {
		cfg.Port = *port
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open store (%s): %w", cfg.DBPath, err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			log.Printf("close store: %v", err)
		}
	}()

	ouiCachePath := filepath.Join(cfg.DataDir, "oui.tsv.gz")
	ouiDB, err := oui.Load(ouiCachePath)
	if err != nil {
		return fmt.Errorf("load OUI database: %w", err)
	}

	broker := api.NewSSEBroker()
	notifier := notify.NewDispatcher(cfgMgr, broker.Broadcast)
	defer notifier.Wait()

	engine := scanner.NewEngine(cfgMgr, st, ouiDB, notifier, broker.Broadcast)
	wanMon := scanner.NewWANMonitor(notifier, broker.Broadcast)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *scanOnce {
		summary, err := engine.TriggerScan(ctx)
		if err != nil {
			return fmt.Errorf("scan-once failed: %w", err)
		}
		log.Printf("scan complete: observed=%d events=%d duration=%dms passiveOnly=%v",
			summary.Observed, summary.Events, summary.DurationMS, summary.PassiveOnly)
		return nil
	}

	bgCtx, cancelBG := context.WithCancel(ctx)
	var bgWG sync.WaitGroup
	bgWG.Add(2)
	go func() {
		defer bgWG.Done()
		engine.Start(bgCtx)
	}()
	go func() {
		defer bgWG.Done()
		wanMon.Start(bgCtx)
	}()

	srv := api.NewServer(cfgMgr, st, engine, notifier, ouiDB, broker, web.StaticFS())
	srv.SetWANMonitor(wanMon)
	addr := fmt.Sprintf("%s:%d", cfg.ListenAddr, cfg.Port)
	log.Printf("NetAlertX-Go starting on http://%s (%s/%s, %d OUI entries, arp-scan=%v, db=%s)",
		addr, runtime.GOOS, runtime.GOARCH, ouiDB.Count(), scanner.ArpScanAvailable(), cfg.DBPath)

	srvErr := srv.ListenAndServe(ctx, addr)
	// Stop background loops and wait for any in-flight scan/WAN check BEFORE
	// deferred notifier.Wait() and st.Close() run.
	cancelBG()
	bgWG.Wait()

	if srvErr != nil {
		return fmt.Errorf("server error: %w", srvErr)
	}
	log.Printf("NetAlertX-Go shut down cleanly")
	return nil
}
