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
	loading := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "loading", http.StatusServiceUnavailable)
	}))
	defer loading.Close()
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := WaitReady(ctx, strings.TrimPrefix(loading.URL, "http://")); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("never ready: %v", err)
	}
}
