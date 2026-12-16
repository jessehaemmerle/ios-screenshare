//go:build !windows

package main

import (
	"os/exec"
	"runtime"
)

const isWindows = false

func openBrowser(url string) error {
	if runtime.GOOS == "darwin" {
		return exec.Command("open", url).Start()
	}
	return exec.Command("xdg-open", url).Start()
}
