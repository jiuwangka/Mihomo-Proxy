package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"mihomo-proxy/internal/api"
	"mihomo-proxy/internal/auth"
	"mihomo-proxy/internal/config"
	"mihomo-proxy/internal/gateway"
	"mihomo-proxy/internal/mihomo"
	"mihomo-proxy/internal/panel"
	"mihomo-proxy/web"
)

func main() {
	cfg := config.Load()

	level := slog.LevelInfo
	switch strings.ToUpper(cfg.LogLevel) {
	case "DEBUG":
		level = slog.LevelDebug
	case "WARN", "WARNING":
		level = slog.LevelWarn
	case "ERROR":
		level = slog.LevelError
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	authMgr, err := auth.NewManager(
		cfg.AuthFile(),
		cfg.TOTPIssuer,
		time.Duration(cfg.SessionTTLHours)*time.Hour,
		cfg.TrustProxy,
	)
	if err != nil {
		logger.Error("init auth manager failed", "error", err)
		os.Exit(1)
	}
	if err := authMgr.SeedAdminIfEmpty(cfg.AdminUser, cfg.AdminPass); err != nil {
		logger.Error("seed initial admin user failed", "error", err)
		os.Exit(1)
	}

	mihomoClient := mihomo.NewClient(cfg.MihomoAPIURL, cfg.MihomoSecret)
	supervisor := mihomo.NewSupervisor(
		cfg.MihomoManaged,
		cfg.MihomoBin,
		cfg.MihomoConfigDir,
		cfg.MihomoConfigFile(),
		mihomoClient,
		logger.With("component", "mihomo"),
	)
	panelSvc := panel.NewService(cfg, mihomoClient, supervisor, logger.With("component", "panel"))

	// Prepare configuration before starting Mihomo so it always boots cleanly.
	if err := panelSvc.NormalizeConfig(); err != nil {
		logger.Error("normalize mihomo config failed", "error", err)
		os.Exit(1)
	}
	if _, err := panelSvc.SyncProxyPoolProvider(ctx, false); err != nil {
		logger.Warn("initial proxy pool sync failed", "error", err)
	}
	if _, err := panelSvc.ApplyState(ctx, false); err != nil {
		logger.Warn("initial state materialization failed", "error", err)
	}

	if err := supervisor.Start(ctx); err != nil {
		logger.Error("start mihomo supervisor failed", "error", err)
		os.Exit(1)
	}
	defer supervisor.Stop()

	// Wait briefly for Mihomo controller API, then apply runtime selection & warmup checks.
	go func() {
		if supervisor.WaitReady(ctx, 15*time.Second) {
			if _, err := panelSvc.ApplyState(ctx, true); err != nil {
				logger.Warn("post-startup apply state failed", "error", err)
			}
			panelSvc.WarmupProviderHealthchecks(ctx)
		}
	}()

	// 1. Proxy data-plane port (default 7890) -> Mihomo internal mixed-port (default 27890)
	gw := gateway.New(
		cfg.ListenAddr(),
		cfg.MihomoInternalHost,
		cfg.MihomoInternalPort,
		logger.With("component", "gateway"),
	)
	proxyAddr, err := gw.Start()
	if err != nil {
		logger.Error("failed to bind proxy port", "addr", cfg.ListenAddr(), "error", err)
		os.Exit(1)
	}

	// 2. Dedicated Web Management & API port (default 17890, root "/")
	apiServer := api.New(panelSvc, authMgr, web.DashboardHTML, web.FaviconSVG, logger.With("component", "api"))
	webLn, err := net.Listen("tcp", cfg.WebListenAddr())
	if err != nil {
		_ = gw.Shutdown(context.Background())
		logger.Error("failed to bind web admin port", "addr", cfg.WebListenAddr(), "error", err)
		os.Exit(1)
	}
	webHTTP := &http.Server{
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		if err := webHTTP.Serve(webLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("web admin server stopped", "error", err)
		}
	}()

	logger.Info(
		"mihomo-proxy gateway online",
		"proxy_listen", proxyAddr.String(),
		"web_listen", webLn.Addr().String(),
		"mihomo_managed", cfg.MihomoManaged,
		"mihomo_internal_port", cfg.MihomoInternalPort,
		"needs_admin_setup", authMgr.NeedsSetup(),
		"api_token_enabled", cfg.AdminToken != "",
	)

	<-ctx.Done()
	logger.Info("shutting down gateway...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = webHTTP.Shutdown(shutdownCtx)
	_ = gw.Shutdown(shutdownCtx)
	supervisor.Stop()
	logger.Info("shutdown complete")
}
