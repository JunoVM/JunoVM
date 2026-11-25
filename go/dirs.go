// Copyright 2026, Dario Casalinuovo.
// SPDX-License-Identifier: LGPL-2.1-or-later

// Package junogo is a pure-Go client of juno cells: the per-cell control
// protocol v1 over the cell's unix socket, and the global operations through
// the juno binary's --json mode.
package junogo

import (
	"fmt"
	"os"
	"path/filepath"
)

// ValidName reports whether name is a legal cell name (same rule as the C code).
func ValidName(name string) bool {
	if name == "" || len(name) > 64 || name[0] == '.' || name[0] == '-' {
		return false
	}
	for _, c := range name {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func baseRuntimeDir() string {
	if d := os.Getenv("JUNO_RUNTIME_DIR"); d != "" {
		return d
	}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "juno")
	}
	return fmt.Sprintf("/tmp/juno-%d", os.Getuid())
}

func baseDataDir() (string, error) {
	if d := os.Getenv("JUNO_DATA_DIR"); d != "" {
		return d, nil
	}
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "juno"), nil
	}
	if d := os.Getenv("HOME"); d != "" {
		return filepath.Join(d, ".local/share/juno"), nil
	}
	return "", fmt.Errorf("junogo: no data directory (set JUNO_DATA_DIR or HOME)")
}

// RuntimeDir is where the named cell keeps its lock, socket and status.
func RuntimeDir(name string) (string, error) {
	if !ValidName(name) {
		return "", fmt.Errorf("junogo: bad cell name %q", name)
	}
	return filepath.Join(baseRuntimeDir(), name), nil
}

// DataDir is where the named cell keeps its spec, log and last exit.
func DataDir(name string) (string, error) {
	if !ValidName(name) {
		return "", fmt.Errorf("junogo: bad cell name %q", name)
	}
	b, err := baseDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(b, name), nil
}
