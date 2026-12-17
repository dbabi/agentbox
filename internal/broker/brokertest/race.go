//go:build race

package brokertest

import "time"

const refusal = time.Second // the race detector runs the decode about ten times slower
