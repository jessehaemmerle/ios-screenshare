//go:build !windows

package store

const isWindows = false

// Outside Windows, confidentiality relies on file permissions (0600/0700).
func protect(b []byte) ([]byte, error)   { return b, nil }
func unprotect(b []byte) ([]byte, error) { return b, nil }
