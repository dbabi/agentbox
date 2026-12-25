package llm

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

// WaitReady polls llama-server's /health at addr until it answers 200, which it does only once the model is loaded;
// until then it answers 503 "Loading model". It is each instance unit's ExecStartPost=, so the unit's start job ends
// only with a ready instance: the socket proxy, ordered after it, forwards no request before, and llm.recycle's start
// returns a ready instance (#287).
func WaitReady(ctx context.Context, addr string) error {
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	last := "no answer"
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/health", nil)
		if err != nil {
			return err
		}
		resp, err := c.Do(req)
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			last = resp.Status
		} else if ctx.Err() == nil { // a request the deadline cut says nothing about the server: keep its last answer (#909)
			last = err.Error()
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("llama-server at %s not ready: %s", addr, last)
		case <-time.After(250 * time.Millisecond):
		}
	}
}
