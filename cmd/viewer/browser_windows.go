//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
)

const isWindows = true

// openBrowser prefers a chromeless Microsoft Edge app window (Edge ships
// with Windows 10/11 and supports WebCodecs), falling back to the default
// browser. Nothing here needs admin rights.
func openBrowser(url string) error {
	for _, base := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles"), os.Getenv("LOCALAPPDATA")} {
		if base == "" {
			continue
		}
		edge := filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe")
		if _, err := os.Stat(edge); err == nil {
			return exec.Command(edge, "--app="+url, "--new-window").Start()
		}
	}
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}
