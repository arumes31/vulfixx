package web

import (
	"context"
	"cve-tracker/internal/config"
	"log/slog"
	"net/http"
	"time"
)

// Server encapsulates the HTTP server lifecycle.
type Server struct {
	httpServer *http.Server
	appPort    string
}

// NewServer configures the HTTP server.
func NewServer(cfg *config.Config, handler http.Handler) *Server {
	return &Server{
		httpServer: &http.Server{
			Addr:              ":" + cfg.AppPort,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
		},
		appPort: cfg.AppPort,
	}
}

// Start runs the server until ctx is cancelled or it fails to start.
func (s *Server) Start(ctx context.Context) error {
	startupErrCh := make(chan error, 1)
	go func() {
		slog.Info("Listening", "port", s.appPort)
		if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			startupErrCh <- err
		}
	}()

	select {
	case err := <-startupErrCh:
		slog.Error("HTTP server failed to start", "error", err)
		return err
	case <-ctx.Done():
		return nil
	}
}

// Shutdown gracefully stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	slog.Info("Shutting down gracefully...")
	if err := s.httpServer.Shutdown(ctx); err != nil {
		return err
	}
	slog.Info("Server stopped.")
	return nil
}
