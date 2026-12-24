//go:build !linux

package gens

import (
	"errors"
	"os"
)

func Exchange(string, string) error { return errors.New("rootd runs on Linux only") }

func dropPages(*os.File) error { return nil }
