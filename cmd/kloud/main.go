package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/davidkukert/kloud/internal/billing"
	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/console"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/events"
	"github.com/davidkukert/kloud/internal/lifecycle"
	"github.com/davidkukert/kloud/internal/mailer"
	"github.com/davidkukert/kloud/internal/metrics"
	"github.com/davidkukert/kloud/internal/migrator"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/payments"
	"github.com/davidkukert/kloud/internal/replication"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3api"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/acme/autocert"
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := config.Load()
	if err != nil {
		slog.Error("falha ao carregar configuração", "err", err)
		os.Exit(1)
	}

	cipher, err := crypto.NewCipher(cfg.EncryptionKey)
	if err != nil {
		slog.Error("falha ao inicializar criptografia", "err", err)
		os.Exit(1)
	}

	store, err := storage.NewLocalStore(cfg.DataDir)
	if err != nil {
		slog.Error("falha ao inicializar armazenamento local", "data_dir", cfg.DataDir, "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := connectWithRetry(ctx, cfg.DatabaseURL, 15, 2*time.Second)
	if err != nil {
		slog.Error("falha ao conectar no PostgreSQL", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := db.Migrate(ctx, pool); err != nil {
		slog.Error("falha ao executar migrations", "err", err)
		os.Exit(1)
	}

	bucketRepo := repo.NewBucketRepo(pool)
	userRepo := repo.NewUserRepo(pool)
	orgRepo := repo.NewOrgRepo(pool)
	auditRepo := repo.NewAuditRepo(pool)
	billingRepo := repo.NewBillingRepo(pool)
	paymentRepo := repo.NewPaymentRepo(pool)
	migrationRepo := repo.NewMigrationRepo(pool)
	webhookDeliveryRepo := repo.NewWebhookDeliveryRepo(pool)
	mailSvc := mailer.NewFromConfig(cfg)

	svc := service.NewStorageService(
		cfg,
		cipher,
		store,
		userRepo,
		bucketRepo,
		repo.NewObjectRepo(pool),
		repo.NewMultipartRepo(pool),
	)
	svc.Orgs = orgRepo
	svc.Audit = auditRepo
	svc.Shares = repo.NewShareRepo(pool)
	svc.Replication = repo.NewReplicationRepo(pool)
	svc.Domains = repo.NewDomainRepo(pool)
	svc.Migrations = migrationRepo
	svc.WebhookDeliveries = webhookDeliveryRepo
	svc.Mailer = mailSvc
	svc.Events = events.NewDispatcher(256, 4)
	svc.Events.SetCipher(cipher)
	svc.Events.SetDeliveryRecorder(webhookDeliveryRepo)
	svc.Events.SetAllowPrivateTargets(cfg.AllowPrivateTargets)
	repWorker := replication.NewWorker(svc)
	svc.Replicator = repWorker
	billingSvc := billing.NewService(cfg, billingRepo, userRepo, auditRepo, cipher)
	billingSvc.SetNotifier(mailSvc)
	billingSvc.SetDeliveryRepo(webhookDeliveryRepo)
	if err := billingSvc.Seed(ctx); err != nil {
		slog.Error("falha ao inicializar planos de cobrança", "err", err)
		os.Exit(1)
	}
	defer billingSvc.Close()
	svc.Billing = billingSvc
	paymentSvc := payments.NewService(cfg, paymentRepo, billingSvc, auditRepo)
	migratorWorker := migrator.NewWorker(svc, migrationRepo)
	defer migratorWorker.Close()
	if n, ferr := migrationRepo.FailInterruptedJobs(ctx); ferr == nil && n > 0 {
		slog.Warn("migrações interrompidas marcadas como falha", "count", n)
	}
	svc.Metrics = metrics.NewRegistry(func(mctx context.Context) (*model.Stats, *model.DiskStats, error) {
		st, _ := bucketRepo.GetStats(mctx, nil)
		dk, _ := store.DiskUsage()
		return st, dk, nil
	})

	lcWorker := lifecycle.NewWorker(svc)

	// CLI administrative mode (does not start background tickers or HTTP servers).
	if len(os.Args) >= 2 && os.Args[1] == "admin" {
		code := runAdminCLI(ctx, cfg, pool, svc, lcWorker, billingSvc, os.Args[2:])
		billingSvc.Close()
		pool.Close()
		os.Exit(code)
	}

	if err := svc.Bootstrap(ctx); err != nil {
		slog.Error("falha no bootstrap inicial", "err", err)
		os.Exit(1)
	}

	lcWorker.Start(ctx)
	billingSvc.Start(ctx)

	consoleHandler := console.NewServer(svc, pool, lcWorker)
	consoleHandler.SetReplicator(repWorker)
	consoleHandler.SetBilling(billingSvc)
	consoleHandler.SetPayments(paymentSvc)
	consoleHandler.SetMigrator(migratorWorker)

	s3Server := &http.Server{
		Addr:              cfg.S3Addr,
		Handler:           s3api.NewServer(svc),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	consoleServer := &http.Server{
		Addr:              cfg.ConsoleAddr,
		Handler:           consoleHandler,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	var acmeMgr *autocert.Manager
	var acmeHTTPServer *http.Server
	if len(cfg.ACMEDomains) > 0 || cfg.ACMEAutoCustomDomains {
		acmeMgr = &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: svc.AllowACMEHost,
			Cache:      autocert.DirCache(cfg.ACMECacheDir),
			Email:      cfg.ACMEEmail,
		}
		s3Server.TLSConfig = acmeMgr.TLSConfig()
		if len(cfg.ACMEDomains) > 0 {
			consoleServer.TLSConfig = acmeMgr.TLSConfig()
		}
		acmeHTTPServer = &http.Server{
			Addr:              ":80",
			Handler:           acmeMgr.HTTPHandler(nil),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			slog.Info("ACME HTTP-01 escutando", "addr", ":80", "domains", cfg.ACMEDomains, "auto_custom_domains", cfg.ACMEAutoCustomDomains)
			if err := acmeHTTPServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Warn("ACME HTTP-01 listener encerrado", "err", err)
			}
		}()
	}

	listenAndServe := func(srv *http.Server) error {
		if srv.TLSConfig != nil {
			return srv.ListenAndServeTLS("", "")
		}
		if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
			return srv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		}
		return srv.ListenAndServe()
	}

	tlsModeFor := func(srv *http.Server) string {
		if srv.TLSConfig != nil {
			return "acme"
		}
		if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
			return "manual"
		}
		return "none"
	}

	errCh := make(chan error, 2)
	go func() {
		slog.Info("API S3 escutando", "addr", cfg.S3Addr, "public_url", cfg.S3PublicURL, "region", cfg.Region, "tls", tlsModeFor(s3Server))
		if err := listenAndServe(s3Server); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		slog.Info("Console Web escutando", "addr", cfg.ConsoleAddr, "metrics", cfg.MetricsEnabled, "tls", tlsModeFor(consoleServer))
		if err := listenAndServe(consoleServer); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		slog.Info("encerrando servidores...")
	case err := <-errCh:
		slog.Error("erro fatal no servidor HTTP", "err", err)
		stop()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = s3Server.Shutdown(shutdownCtx)
	_ = consoleServer.Shutdown(shutdownCtx)
	if acmeHTTPServer != nil {
		_ = acmeHTTPServer.Shutdown(shutdownCtx)
	}
	slog.Info("kloud finalizado")
}

func connectWithRetry(ctx context.Context, databaseURL string, attempts int, delay time.Duration) (*pgxpool.Pool, error) {
	var lastErr error
	for i := 1; i <= attempts; i++ {
		pool, err := db.Connect(ctx, databaseURL)
		if err == nil {
			return pool, nil
		}
		lastErr = err
		slog.Warn("aguardando PostgreSQL...", "attempt", i, "max", attempts, "err", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
	return nil, lastErr
}
