package main

import (
	"context"
	"io"
	"log"
	"runtime/debug"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/nas-guestbook/nas-guestbook/internal/api"
	"github.com/nas-guestbook/nas-guestbook/internal/capture"
	"github.com/nas-guestbook/nas-guestbook/internal/config"
	"github.com/nas-guestbook/nas-guestbook/internal/docker"
	"github.com/nas-guestbook/nas-guestbook/internal/geo"
	"github.com/nas-guestbook/nas-guestbook/internal/mcp"
	"github.com/nas-guestbook/nas-guestbook/internal/notify"
	"github.com/nas-guestbook/nas-guestbook/internal/query"
	"github.com/nas-guestbook/nas-guestbook/internal/storage"
	"github.com/nas-guestbook/nas-guestbook/web"
)

// Set at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	// NAS boxes are memory-tight: collect earlier so RSS stays low.
	debug.SetGCPercent(50)
	cfg := config.Load()
	if err := os.MkdirAll(cfg.DataDir, 0o755); err != nil {
		log.Fatalf("create data dir: %v", err)
	}
	// Geo databases are baked into the image at /app/geo; copy into the data
	// volume on first run so users can update them by replacing the files.
	for _, name := range []string{"ip2region_v4.xdb", "ip2region_v6.xdb"} {
		dst := filepath.Join(cfg.DataDir, name)
		if _, err := os.Stat(dst); os.IsNotExist(err) {
			if src, err := os.Open(filepath.Join("/app/geo", name)); err == nil {
				if out, err := os.Create(dst); err == nil {
					_, _ = io.Copy(out, src)
					_ = out.Close()
				}
				_ = src.Close()
			}
		}
	}

	store, err := storage.Open(filepath.Join(cfg.DataDir, "guestbook.db"))
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer store.Close()

	geoDB := geo.New(cfg.DataDir)
	agg := capture.NewAggregator(store, geoDB, cfg)
	dockerPorts := docker.New(cfg.DockerSock)
	agg.QBExtra = dockerPorts.QBPorts
	if sender := notify.New(cfg.NotifyURL, cfg.NotifyToken); sender != nil {
		agg.Notify = sender.Send
		log.Printf("notify: webhook alerts enabled")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go geoDB.UpdateLoop(ctx, 12*time.Hour)

	if cfg.Demo {
		if err := store.SeedDemo(); err != nil {
			log.Printf("seed demo: %v", err)
		}
	}
	go agg.Run(ctx)
	go store.MaintenanceLoop(ctx, cfg)

	cap := capture.New(cfg, agg)
	if !cfg.Demo && !cfg.DisableCapture {
		go cap.Run(ctx)
	} else {
		cap.SetStatus("disabled")
	}

	queries := query.New(store.DB())
	mcpSrv := &mcp.Server{Cfg: cfg, Queries: queries, Agg: agg}
	app := &api.App{
		Cfg: cfg, Store: store, Queries: queries, Agg: agg, Capture: cap,
		Docker: dockerPorts, Geo: geoDB, Index: web.Index,
		Version: version, MCP: mcpSrv.Handler,
	}
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           app.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	if cfg.Password == "" {
		log.Printf("WARNING: PASSWORD is empty; panel has no login. Bind ADDR to your LAN address and set PASSWORD.")
	}
	log.Printf("访客簿 NasGuestbook listening on %s (data=%s iface=%q)", cfg.Addr, cfg.DataDir, cfg.Iface)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("http: %v", err)
	}
}
