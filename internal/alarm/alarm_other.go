//go:build !linux

package alarm

import "time"

// Sleep is time.Sleep where the box's services don't run; on a box it is alarm_linux.go's.
func Sleep(d time.Duration) { time.Sleep(d) }
