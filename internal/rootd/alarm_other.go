//go:build !linux

package rootd

import "time"

// floorSleep is time.Sleep where rootd doesn't run; on a box it is alarm_linux.go's.
func floorSleep(d time.Duration) { time.Sleep(d) }
