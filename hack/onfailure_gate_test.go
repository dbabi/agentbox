package hack

import (
	"os"
	"regexp"
	"testing"

	"agentbox/internal/onfailure"
)

// TestOnfailureGatePrompt: the onfailure gate holds a triage task's prompt to the fixed text it keeps (#755), so that
// copy must be onfailure.Prompt's own, byte for byte: a change to the text changes the gate in the same pull request.
func TestOnfailureGatePrompt(t *testing.T) {
	src, err := os.ReadFile("onfailure-gate/checks.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)<<'FIXED'\n(.*?)\nFIXED\n`).FindSubmatch(src)
	if m == nil {
		t.Fatal("the fixed text's here-document not found in onfailure-gate/checks.sh")
	}
	if got, want := string(m[1])+"\n", onfailure.Prompt(nil); got != want {
		t.Fatalf("the gate's fixed text\n%q\nonfailure.Prompt's\n%q", got, want)
	}
}
