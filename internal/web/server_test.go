package web

import (
	"context"
	"cve-tracker/internal/config"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestServer_StartAndShutdown(t *testing.T) {
	srv := NewServer(&config.Config{AppPort: "0"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx) }()

	time.Sleep(100 * time.Millisecond)

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		t.Errorf("Shutdown failed: %v", err)
	}

	cancel()
	select {
	case startErr := <-errCh:
		if startErr != nil {
			t.Errorf("Start returned unexpected error: %v", startErr)
		}
	case <-time.After(2 * time.Second):
		t.Error("timed out waiting for Start to exit after Shutdown")
	}
}

func TestServer_StartHTTPFailure(t *testing.T) {
	// Hold a port so the HTTP server cannot bind it.
	lis, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer lis.Close()
	_, port, err := net.SplitHostPort(lis.Addr().String())
	if err != nil {
		t.Fatalf("failed to split host/port: %v", err)
	}

	srv := NewServer(&config.Config{AppPort: port}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(context.Background()) }()

	select {
	case startErr := <-errCh:
		if startErr == nil {
			t.Error("expected HTTP server startup to fail because port is already bound, got nil")
		}
	case <-time.After(5 * time.Second):
		t.Error("timed out waiting for HTTP server startup failure")
	}
}
