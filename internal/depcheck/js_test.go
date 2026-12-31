package depcheck

import (
	"os"
	"strings"
	"testing"
)

func TestTry(t *testing.T) {
	for _, c := range []struct {
		name string
		read func([]byte) ([]Pin, error)
	}{{"yarn-v1.lock", YarnLock}, {"pnpm-v9.yaml", PnpmLock}, {"bun-v1.jsonc", BunLock}} {
		b, err := os.ReadFile("testdata/" + c.name)
		if err != nil {
			t.Fatal(err)
		}
		ps, err := c.read(b)
		t.Logf("%s: %d\n%s", c.name, len(ps), strings.ReplaceAll(show("npm", ps, err), "==\n", "\n"))
	}
}
