package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/Joshlovellsmith/netalertx-go/internal/api"
	"github.com/Joshlovellsmith/netalertx-go/internal/config"
	"github.com/Joshlovellsmith/netalertx-go/internal/notify"
	"github.com/Joshlovellsmith/netalertx-go/internal/oui"
	"github.com/Joshlovellsmith/netalertx-go/internal/scanner"
	"github.com/Joshlovellsmith/netalertx-go/internal/store"
	"github.com/Joshlovellsmith/netalertx-go/internal/web"
)

func main() {
	var (
		configPath = flag.String("config", "", "path to config.json (default: OS data dir)")
		listen     = flag.String("listen", "", "override listen address (e.g. 0.0.0.0)")
		port       = flag.Int("port", 0, "override HTTP port (default 20211)")
		scanOnce   = flag.Bool("scan-once", false, "run a single scan and exit")
	)
	flag.Parse()

	cfgMgr, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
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
		log.Fatalf("open store (%s): %v", cfg.DBPath, err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			log.Printf("close store: %v", err)
		}
	}()

	ouiDB, err := oui.LoadEmbedded()
	if err != nil {
		log.Fatalf("load embedded OUI database: %v", err)
	}

	broker := api.NewSSEBroker()
	notifier := notify.NewDispatcher(cfgMgr, broker.Broadcast)
	defer notifier.Wait()

	engine := scanner.NewEngine(cfgMgr, st, ouiDB, notifier, broker.Broadcast)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *scanOnce {
		summary, err := engine.TriggerScan(ctx)
		if err != nil {
			log.Fatalf("scan-once failed: %v", err)
		}
		log.Printf("scan complete: observed=%d events=%d duration=%dms passiveOnly=%v",
			summary.Observed, summary.Events, summary.DurationMS, summary.PassiveOnly)
		return
	}

	go engine.Start(ctx)

	srv := api.NewServer(cfgMgr, st, engine, notifier, ouiDB, broker, web.StaticFS())
	addr := fmt.Sprintf("%s:%d", cfg.ListenAddr, cfg.Port)
	log.Printf("NetAlertX-Go starting on http://%s (%s/%s, %d OUI entries, arp-scan=%v, db=%s)",
		addr, runtime.GOOS, runtime.GOARCH, ouiDB.Count(), scanner.ArpScanAvailable(), cfg.DBPath)

	if err := srv.ListenAndServe(ctx, addr); err != nil {
		log.Fatalf("server error: %v", err)
	}
	log.Printf("NetAlertX-Go shut down cleanly")
}
