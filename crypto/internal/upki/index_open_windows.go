// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package upki

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func readFilterFile(path string) ([]byte, error) {
	f, err := openCacheFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func openCacheFile(path string) (*os.File, error) {
	parent := filepath.Dir(path)
	if info, err := os.Stat(parent); err == nil && !info.IsDir() {
		return nil, syscall.ENOTDIR
	}
	dir, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.Open(filepath.Base(path))
}
