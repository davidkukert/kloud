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

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/console"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/lifecycle"
	"github.com/davidkukert/kloud/internal/metrics"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3api"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
	"github.com/jackc/pgx/v5/pgxpool"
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
	svc := service.NewStorageService(
		cfg,
		cipher,
		store,
		repo.NewUserRepo(pool),
		bucketRepo,
		repo.NewObjectRepo(pool),
		repo.NewMultipartRepo(pool),
	)
	svc.Audit = repo.NewAuditRepo(pool)
	svc.Metrics = metrics.NewRegistry(func(mctx context.Context) (*model.Stats, *model.DiskStats, error) {
		st, _ := bucketRepo.GetStats(mctx, nil)
		dk, _ := store.DiskUsage()
		return st, dk, nil
	})

	if err := svc.Bootstrap(ctx); err != nil {
		slog.Error("falha no bootstrap inicial", "err", err)
		os.Exit(1)
	}

	lcWorker := lifecycle.NewWorker(svc)
	lcWorker.Start(ctx)

	s3Server := &http.Server{
		Addr:              cfg.S3Addr,
		Handler:           s3api.NewServer(svc),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	consoleServer := &http.Server{
		Addr:              cfg.ConsoleAddr,
		Handler:           console.NewServer(svc, pool, lcWorker),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		slog.Info("API S3 escutando", "addr", cfg.S3Addr, "public_url", cfg.S3PublicURL, "region", cfg.Region)
		if err := s3Server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		slog.Info("Console Web escutando", "addr", cfg.ConsoleAddr, "metrics", cfg.MetricsEnabled)
		if err := consoleServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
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
