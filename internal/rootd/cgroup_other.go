//go:build !linux

package rootd

import "errors"

func watchEvents(string) (<-chan struct{}, func()) { return make(chan struct{}), func() {} }

func makeTaskDir(string, string, uint32) error { return errors.New("rootd runs on Linux only") }
