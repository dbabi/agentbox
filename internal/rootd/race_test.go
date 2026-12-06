//go:build race

package rootd

// The race detector's run takes D-G4's property test at a tenth of its cases: it runs each case ten times slower, and
// the run without -race takes all 10,000.
func init() { quoteCases = 1000 }
