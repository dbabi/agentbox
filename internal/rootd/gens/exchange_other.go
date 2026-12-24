//go:build !linux

package gens

import "errors"

func Exchange(string, string) error { return errors.New("rootd runs on Linux only") }
