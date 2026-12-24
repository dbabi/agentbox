package gens

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The kernel's own tables, as Linux 7.0 prints them: the IPv4 one with its header and padding, and the IPv6 one with
// the reject entry it always holds.
const (
	route4Head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT                                                       \n"
	route4LAN  = "enp0s1\t0002000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0                                                                             \n"
	route4Def  = "enp0s1\t00000000\t0202000A\t0003\t0\t0\t100\t00000000\t0\t0\t0                                                                           \n"
	route6None = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n"
	route6LAN  = "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001   enp0s1\n"
	route6Def  = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000002 00000064 00000005 00000000 00450003   enp0s1\n"
)

// defaultRouteSeeds are FuzzDefaultRoute's seeds, held as a table until #745's pull request 2 makes it a target:
// f.Add each pair, then f.Fuzz(func(t *testing.T, v4, v6 []byte) { checkDefaultRoute(t, v4, v6) }).
var defaultRouteSeeds = []struct {
	name, v4, v6 string
	want         bool
}{
	{"nothing", "", "", false},
	{"IPv4", route4Head + route4Def + route4LAN, route6None + route6LAN, true},
	{"IPv6 alone", route4Head, route6LAN + route6Def + route6None, true},
	{"no default in either", route4Head + route4LAN, route6None + route6LAN + route6None, false},
	{"an IPv4 unreachable default", route4Head + strings.Replace(strings.Replace(route4Def, "0202000A\t0003", "00000000\t0201", 1), "enp0s1", "*", 1), "", false},
	{"an IPv4 unreachable default on a device", route4Head + strings.Replace(route4Def, "\t0003\t", "\t0203\t", 1), "", false},
	{"an IPv4 blackhole default", route4Head + strings.Replace(strings.Replace(route4Def, "0202000A\t0003", "00000000\t0001", 1), "enp0s1", "*", 1), "", false},
	{"half of a VPN's 0.0.0.0/1", route4Head + strings.Replace(route4Def, "\t100\t00000000", "\t100\t00000080", 1), "", false},
	{"an IPv4 default that is not up", route4Head + strings.Replace(route4Def, "\t0003\t", "\t0002\t", 1), "", false},
	{"an IPv6 blackhole default", "", strings.Replace(route6Def, "00450003", "00200201", 1), false},
	{"IPv6's ::/1", "", strings.Replace(route6Def, " 00 ", " 01 ", 1), false},
	{"an IPv6 default through a tunnel with no gateway", "", strings.Replace(strings.Replace(route6Def, "fe800000000000000000000000000002", strings.Repeat("0", 32), 1), "00450003", "00000001", 1), true},
	{"cut lines", "enp0s1\t00000000\t0202000A\t0003", strings.TrimSuffix(route6Def, "   enp0s1\n"), false},
	{"flags that are no number", strings.Replace(route4Def, "0003", "xxxx", 1), strings.Replace(route6Def, "00450003", "1000000001", 1), false},
	{"bytes", "\x00\xff\n\t\t\t\t\t\t\t\t\n", strings.Repeat("0 ", 12) + "\n\n", false},
}

// TestDefaultRoute: an IPv4 or an IPv6 default route counts (#741): one to the whole address space that is up, through a
// device, and no reject or blackhole route. The box's own tables are read under /proc, and one that is missing is none.
func TestDefaultRoute(t *testing.T) {
	b := newBox(t)
	if defaultRoute() {
		t.Error("a default route with no tables")
	}
	for _, tc := range defaultRouteSeeds {
		if got := hasDefault([]byte(tc.v4), []byte(tc.v6)); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
		b.write(filepath.Join(procDir, "net/route"), tc.v4)
		b.write(filepath.Join(procDir, "net/ipv6_route"), tc.v6)
		if got := defaultRoute(); got != tc.want {
			t.Errorf("%s, under /proc: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// checkDefaultRoute is FuzzDefaultRoute's body (#745 lands the target): hasDefault never panics, and it finds a default
// route exactly when one line alone holds it, with the up flag, whatever stands around that line.
func checkDefaultRoute(t *testing.T, v4, v6 []byte) {
	t.Helper()
	one := func(b []byte, f func(l []byte) bool) bool {
		return slices.ContainsFunc(strings.SplitAfter(string(b), "\n"), func(l string) bool { return f([]byte(l)) })
	}
	four := one(v4, func(l []byte) bool { return hasDefault(l, nil) })
	six := one(v6, func(l []byte) bool { return hasDefault(nil, l) })
	if got := hasDefault(v4, v6); got != (four || six) {
		t.Fatalf("hasDefault(%q, %q) is %v, by line %v and %v", v4, v6, got, four, six)
	}
	if four && !strings.Contains(string(v4), "00000000") || six && !strings.Contains(string(v6), strings.Repeat("0", 32)) {
		t.Fatalf("a default route to no address in %q or %q", v4, v6)
	}
}

func TestDefaultRouteFuzzSeeds(t *testing.T) {
	for _, tc := range defaultRouteSeeds {
		checkDefaultRoute(t, []byte(tc.v4), []byte(tc.v6))
	}
}

// Lost names each part of the network that the base had and the trial has not, and nothing the base had not either.
func TestNetLost(t *testing.T) {
	all := Net{Route: true, DNS: true, Tailscale: true}
	for _, tc := range []struct {
		trial, base Net
		want        []string
	}{
		{all, all, nil},
		{Net{}, Net{}, nil},
		{all, Net{}, nil},
		{Net{}, all, []string{"default route", "DNS answer", "running Tailscale"}},
		{Net{Route: true, DNS: true}, all, []string{"running Tailscale"}},
		{Net{Tailscale: true}, Net{Route: true}, []string{"default route"}},
		{Net{Route: true}, Net{DNS: true}, []string{"DNS answer"}},
	} {
		if got := tc.trial.Lost(tc.base); !slices.Equal(got, tc.want) {
			t.Errorf("%+v against %+v lost %q, want %q", tc.trial, tc.base, got, tc.want)
		}
	}
}

// #741: a boot whose one failed unit is systemd's wait for the network counts as up, since an offline box has it at every
// boot. Any other failed unit, beside it or alone, does not, nor does a boot that still goes on.
func TestSystemDown(t *testing.T) {
	for _, tc := range []struct {
		name, state, failed string
		bad                 bool
	}{
		{"up", "running", "", false},
		{"offline", "degraded", waitOnline, false},
		{"a failed unit", "degraded", "fwupd-refresh.service", true},
		{"offline, and a failed unit", "degraded", "ntfy.service\n\n" + waitOnline, true},
		{"degraded, its failed units not listed", "degraded", "", true},
		{"offline, before the boot is done", "starting", waitOnline, true},
		{"systemctl fails", "", "", true},
	} {
		bad := systemDown(func(args ...string) string {
			if args[0] == "is-system-running" {
				return tc.state
			}
			return tc.failed
		})
		if (len(bad) != 0) != tc.bad || tc.bad && bad[0] != "system is "+tc.state+", not running (boot unfinished or a unit failed)" {
			t.Errorf("%s: %q", tc.name, bad)
		}
	}
}
