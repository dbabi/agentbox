//go:build race

package main

// TestBuild's work is in child processes, go build, gzip and minisign, so the race detector has nothing of it to check.
// Its sixteen builds only load CI's race step, where timing tests then miss their budgets (#468); the plain run keeps it.
func init() {
	skipUnderRace = "the race detector sees none of TestBuild's child processes; the run without -race covers it"
}
