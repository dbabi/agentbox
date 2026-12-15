//go:build race

package seccomp

// TestInstallServiceBusy's work is in child processes, which the race detector does not see, and under -race each
// child takes about a second, against 10 ms without; the run without -race covers it.
func init() {
	skipUnderRace = "the race detector sees none of TestInstallServiceBusy's child processes; the run without -race covers it"
}
