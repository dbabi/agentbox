//go:build race

package attach

// The race detector makes a check take two to four times as long for the same work, so TestCheckEnds lets it do an eighth.
func init() { checkShare = 8 }
