// Package decidetest is a stand-in for agentbox-llm@decide (#31): it answers decide's one-token question in
// llama-server's own reply shape, with the reply its caller picks, so tests and test VMs drive escalations, bad replies
// and labels without the model. hack/v53-gate's relay replays chosen replies with it too (#32).
package decidetest

import (
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Request is decide's request as the stand-in got it: the op its user message names, that message, and the body.
type Request struct {
	Op, User string
	Body     []byte
}

// Server answers each question about an op with Answer's reply body; nil Answer is Digit(1, 0.95). It keeps every such
// request it got. agentboxd's own requests (#983) reach neither Answer nor Requests: Server counts the resets, and
// answers the typical question with Typical's reply; nil Typical is Digit(1, 0.95).
type Server struct {
	Answer  func(Request) []byte
	Typical func() []byte

	mu     sync.Mutex
	reqs   []Request
	resets int
	fixed  bool // the last request was a reset, so the instance holds the reset's prompt
}

// agentboxd's own requests, by their user message: the reset's, and how the typical question's starts.
const (
	reset   = "op"
	typical = "op: file.write\npath: /srv/decide-speed/"
)

// Serve answers on ln until it closes.
func (s *Server) Serve(ln net.Listener) error { return http.Serve(ln, s) }

// Requests are the requests s got, oldest first.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.reqs...)
}

// Resets is how many resets s got.
func (s *Server) Resets() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resets
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var body struct {
		Messages []struct{ Role, Content string } `json:"messages"`
	}
	req := Request{Body: b}
	if json.Unmarshal(b, &body) == nil && len(body.Messages) == 2 {
		req.User = body.Messages[1].Content
		first, _, _ := strings.Cut(req.User, "\n")
		req.Op = strings.TrimPrefix(first, "op: ")
	}
	reply := Digit(1, 0.95)
	s.mu.Lock()
	again := s.fixed
	s.fixed = req.User == reset
	s.mu.Unlock()
	switch {
	case req.User == reset:
		s.mu.Lock()
		s.resets++
		s.mu.Unlock()
		if again { // it reads one token of any prompt, and still holds the rest of this one
			reply = Timed(reply, 84, 5*time.Millisecond)
		}
	case strings.HasPrefix(req.User, typical):
		if s.Typical != nil {
			reply = s.Typical()
		}
	default:
		s.mu.Lock()
		s.reqs = append(s.reqs, req)
		s.mu.Unlock()
		if s.Answer != nil {
			reply = s.Answer(req)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(reply)
}

// Reply is llama-server's chat completion reply whose one token is content, with top as its top tokens' log
// probabilities: token to probability, which Reply logs. Its instance held the fixed prompt, and worked for 100 ms.
func Reply(content string, top map[string]float64) []byte {
	type tok struct {
		Token   string  `json:"token"`
		Logprob float64 `json:"logprob"`
	}
	var tops []tok
	for t, p := range top {
		tops = append(tops, tok{t, logOf(p)})
	}
	b, _ := json.Marshal(map[string]any{"object": "chat.completion", "choices": []any{map[string]any{
		"index": 0, "finish_reason": "length", "message": map[string]string{"role": "assistant", "content": content},
		"logprobs": map[string]any{"content": []any{map[string]any{"token": content, "logprob": logOf(top[content]), "top_logprobs": tops}}},
	}}})
	return Timed(b, 80, 100*time.Millisecond)
}

// Timed is the reply b of an instance that still held cached tokens of the prompt and worked for took on the rest.
func Timed(b []byte, cached int, took time.Duration) []byte {
	var m map[string]any
	json.Unmarshal(b, &m)
	m["timings"] = map[string]any{"cache_n": cached, "prompt_n": 90, "prompt_ms": float64(took) / 1e6, "predicted_n": 1, "predicted_ms": 0}
	b, _ = json.Marshal(m)
	return b
}

// Digit is a reply of digit d with probability p, the rest spread evenly over the other four digits.
func Digit(d int, p float64) []byte {
	top := map[string]float64{}
	for i := 1; i <= 5; i++ {
		top[string(rune('0'+i))] = (1 - p) / 4
	}
	top[string(rune('0'+d))] = p
	return Reply(string(rune('0'+d)), top)
}

// logOf is p's natural log, as llama-server sends a probability of 0: float32's lowest value, since JSON has no -Inf.
func logOf(p float64) float64 {
	if p <= 0 {
		return -3.4028234663852886e38
	}
	return math.Log(p)
}
