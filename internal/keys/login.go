package keys

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"

	"agentbox/internal/broker"
)

// LoginPrefix begins each token of a Claude login: `claude setup-token` prints one that starts sk-ant-oat01-.
const LoginPrefix = "sk-ant-oat"

// ValidLogin reports whether v can be a Claude login: the prefix and visible ASCII, which an HTTP header carries as is,
// 32 to 4,096 bytes in all. What follows the prefix has no documented grammar.
func ValidLogin(v string) bool {
	return strings.HasPrefix(v, LoginPrefix) && len(v) >= 32 && len(v) <= 4096 &&
		!strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' })
}

// loginBetas are betas and the capability that Anthropic requires with a login (code.claude.com/docs/en/llm-gateway:
// a gateway "must forward Authorization and the OAuth capability in anthropic-beta"). Claude Code sends it.
var loginBetas = append(slices.Clone(betas), "oauth-2025-04-20")

// LoginHash is what rootd registers a session's login as, and all that agentbox keeps of it outside that session's home.
func LoginHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// credential is what a request goes to its vendor with: the box's key, or an attach session's own Claude login (#370),
// which keys takes from the request itself and holds only while it serves it.
type credential struct {
	secret string
	login  bool
}

// String names the credential for a log line. It keeps the secret out of one that prints a credential by mistake.
func (c credential) String() string {
	if c.login {
		return "login"
	}
	return "key"
}

// login checks the credential that r itself brings (#370). On the Anthropic endpoints of an attach session that has a
// login it must be that login, which login returns: the box's key never stands in for it. Everywhere else, on a task's
// socket, a session's without a login and each other vendor's endpoints, a request that brings a Claude login is
// refused, so the box's key never stands in for that one either. ok is false for a refusal, and nothing goes upstream.
func login(r *http.Request, t *broker.Task, vendor string) (token string, ok bool) {
	if t.Login != "" && vendor == "anthropic" {
		token, ok = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(LoginHash(token)), []byte(t.Login)) != 1 {
			return "", false
		}
		return token, true
	}
	for _, v := range slices.Concat(r.Header.Values("Authorization"), r.Header.Values("X-Api-Key")) {
		if strings.Contains(v, LoginPrefix) {
			return "", false
		}
	}
	return "", true
}
