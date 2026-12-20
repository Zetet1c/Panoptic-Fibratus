// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
	"os"
	"path/filepath"
	"testing"
)

func TestStockOnly(t *testing.T) {
	exe := `C:\Program Files\Fibratus\Bin\fibratus.exe`
	cfg := mgr.Config{StartType: mgr.StartAutomatic, ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, ServiceStartName: "LocalSystem", BinaryPathName: `"` + exe + `"`}
	if !stockService(cfg, exe) || !versionMatches("│ Version │ 3.1.1 │") {
		t.Fatal("expected default service")
	}
	cfg.BinaryPathName += " --other"
	if stockService(cfg, exe) || versionMatches("Version 3.1.10") {
		t.Fatal("accepted alternate configuration")
	}
}
func TestProtectedRollback(t *testing.T) {
	root := t.TempDir()
	dir, err := staging(root)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "active.yml")
	orig := []byte("original")
	if privateWrite(path, orig) != nil || privateWrite(filepath.Join(dir, "candidate.yml"), []byte("change")) != nil {
		t.Fatal("write")
	}
	calls := 0
	stage, err := activate(path, dir, orig, func() error {
		calls++
		if calls == 1 {
			return errors.New("test")
		}
		return nil
	})
	current, e := os.ReadFile(path)
	if e != nil || stage != "service" || err == nil || calls != 2 || string(current) != "original" {
		t.Fatal("rollback failed", e, err)
	}
}
