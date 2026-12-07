package approvald

import (
	"bytes"
	"slices"
	"testing"

	"agentbox/internal/approvald/wire"
)

// FuzzRequest drives the decoders through the handler: on any body for any route, approvald answers 200 with rootd's
// reply exactly when wire.DecodeBody takes the body, after one line on approve.sock that rootd's wire.DecodeLine reads
// back as the same call, and 400 or 404 with no line otherwise.
func FuzzRequest(f *testing.F) {
	paths := []string{"/api/get", "/api/approve", "/api/finish"}
	for i, b := range []string{getBody, approveBody, finishBody} {
		f.Add(uint8(i), []byte(b))
		f.Add(uint8(i), []byte(getBody))
	}
	f.Add(uint8(0), []byte(`{"id":"`+pnd+`","id":"x"}`))
	f.Add(uint8(1), []byte(`{"op":"pending.get","id":"`+pnd+`"}`))
	f.Add(uint8(2), []byte("\x00"))
	const reply = `{"ok":false,"reason":"refused"}` + "\n"
	st := newStub(f, reply)
	s := New(st.path)
	f.Fuzz(func(t *testing.T, route uint8, body []byte) {
		path := paths[int(route)%len(paths)]
		c, ok := wire.DecodeBody(routes[path], body)
		var line []byte
		if ok {
			line = c.Line()
			back, method, lok := wire.DecodeLine(line)
			if len(line) > wire.MaxLine || !lok || method != routes[path] || back.ID != c.ID || back.RegID != c.RegID || len(back.Parts) != len(c.Parts) {
				t.Fatalf("%s %q: the line %q reads back as %+v, %v", path, body, line, back, lok)
			}
			for k, b := range c.Parts {
				if !bytes.Equal(back.Parts[k], b) {
					t.Fatalf("%s %q: %s changed", path, body, k)
				}
			}
		}
		before := len(st.got())
		w := serve(s, req(path, string(body), nil))
		got := st.got()[before:]
		switch {
		case ok && (w.Code != 200 || w.Body.String() != reply || !slices.Equal(got, []string{string(line)})):
			t.Fatalf("%s %q: %d, approve.sock got %q; want 200 and %q", path, body, w.Code, got, line)
		case !ok && len(body) <= maxBody && (w.Code != 400 || len(got) != 0):
			t.Fatalf("%s %q: %d, approve.sock got %q; want 400 and no line", path, body, w.Code, got)
		case !ok && len(body) > maxBody && (w.Code != 404 || len(got) != 0):
			t.Fatalf("%s: a body of %d bytes: %d, approve.sock got %q", path, len(body), w.Code, got)
		}
	})
}
