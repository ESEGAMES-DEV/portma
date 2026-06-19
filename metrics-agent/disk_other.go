//go:build !linux

package main

import "errors"

var errUnsupportedStatfs = errors.New("statfs unsupported on this platform")

type syscallStatfs struct {
	Blocks uint64
	Bavail uint64
	Bsize  int64
}

func statfs(path string, stat *syscallStatfs) error {
	return errUnsupportedStatfs
}
