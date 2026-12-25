package opstest

import (
	"fmt"
	"strconv"
	"testing"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// #32 (C-G7): a reply from rootd or the gate that holds an app's account, uid, port or sub-id start fails the run. Its
// name, an id that happens to spell one of the numbers, and any other number do not.
func TestAppIDs(t *testing.T) {
	bad := func(text string) bool {
		var rootd, gate Recorder
		b := fmt.Sprintf(`{"ok":true,"opId":"op_01ARZ3NDEKTSV4RRFFQ69G5FAV","result":{"state":%s}}`, text)
		rootd.Rootd("app.status", []byte(`{"app":"web"}`), []byte(b))
		gate.Gate("app.status", []byte(`{"app":"web"}`), ops.Sent{}, []byte(`{"jsonrpc":"2.0","id":1,"result":`+b+`}`))
		if (len(rootd.bad) == 0) != (len(gate.bad) == 0) {
			t.Fatalf("%s: rootd's reply %v, the gate's %v", text, rootd.bad, gate.bad)
		}
		return len(rootd.bad) > 0
	}
	for _, m := range []int{1, 7, 999} {
		a := accounts.App{M: m}
		for _, n := range []int{a.UID(), a.IngressPort(), 10000 + m, a.SubID()} {
			for _, text := range []string{strconv.Itoa(n), fmt.Sprintf(`"127.0.0.1:%d"`, n), fmt.Sprintf(`"uid %d, or so"`, n)} {
				if !bad(text) {
					t.Errorf("M %d: %s passes", m, text)
				}
			}
			for _, text := range []string{fmt.Sprintf(`"snap_01KG%dAAAAAAAAAAAAAAAAA"`, n), fmt.Sprintf(`"1%d"`, n), fmt.Sprintf(`"%d1"`, n)} {
				if bad(text) {
					t.Errorf("M %d: %s fails, and it is no number of its own", m, text)
				}
			}
		}
		for _, text := range []string{`"` + a.User() + `"`, `"` + a.Srv() + `/data"`} {
			if !bad(text) {
				t.Errorf("M %d: %s passes", m, text)
			}
		}
	}
	none := accounts.App{}
	for _, text := range []string{`"running"`, `"app-web"`, strconv.Itoa(none.UID()), strconv.Itoa(none.IngressPort()), "10000", strconv.Itoa(none.SubID()), "46000", "1766570000000"} {
		if bad(text) {
			t.Errorf("%s fails, and it is no app's", text)
		}
	}
}
