package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The readiness wait (#287): llama-server answers /health with 503 while its model loads, and WaitReady returns only at
// the first 200; with no 200 in time it fails with the last answer.
func TestWaitReady(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" || n.Add(1) < 3 {
			http.Error(w, `{"error":{"code":503,"message":"Loading model"}}`, http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := WaitReady(ctx, strings.TrimPrefix(srv.URL, "http://")); err != nil || n.Load() != 3 {
		t.Errorf("WaitReady: %v after %d polls", err, n.Load())
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	var asked atomic.Int64
	loading := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if asked.Add(1) == 3 { // its first answers are in, however slow the machine is
			cancel()
		}
		http.Error(w, "loading", http.StatusServiceUnavailable)
	}))
	defer loading.Close()
	if err := WaitReady(ctx, strings.TrimPrefix(loading.URL, "http://")); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("never ready: %v", err)
	}
}

// A request the deadline cuts doesn't replace the server's last answer (#909). The server answers 503 once and holds the
// next request; the end of the context comes from its handler, so it falls into that request on a slow machine too.
func TestWaitReadyKeepsLastAnswer(t *testing.T) {
	ctx, deadline := context.WithCancel(context.Background())
	defer deadline()
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) > 1 {
			deadline()
			<-r.Context().Done()
			return
		}
		http.Error(w, "loading", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	if err := WaitReady(ctx, strings.TrimPrefix(srv.URL, "http://")); err == nil || !strings.Contains(err.Error(), "503") || n.Load() != 2 {
		t.Errorf("a held request after a 503: %v after %d polls", err, n.Load())
	}
}
