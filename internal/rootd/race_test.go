//go:build race

package rootd

// The race detector's run takes D-G4's property test at a fifth of its cases: it runs each case ten times slower, and
// the run without -race takes all 10,000. At a tenth, with net.allow_domain bound (#359), no case priced ask_phone
// unchecked, which the test requires. So the outcomes it sees are a part of the full run's (#26).
func init() { quoteCases, exactOutcomes = 2000, false }
