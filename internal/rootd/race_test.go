//go:build race

package rootd

// The race detector's run takes D-G4's property test at a fifth of its cases: it runs each case ten times slower, and
// the run without -race takes all 10,000. At a tenth, with net.allow_domain bound (#359), no case priced ask_phone
// unchecked, which the test requires. So the outcomes it sees are a part of the full run's (#26). It takes the model
// tests at a fifth of their walks too, 400 and 200 (#618): at 2,000 and 1,000 they were half of this package's time
// under -race on CI's amd64 runner. A fifth still reaches every crash point, and TestRecovery, TestBatchRecovery and
// TestOpResolve check each crash point and op.resolve on their own.
func init() { quoteCases, exactOutcomes, pendingRuns, batchRuns = 2000, false, 400, 200 }
