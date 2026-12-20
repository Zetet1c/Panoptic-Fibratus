// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"errors"
	"github.com/rabbitstack/fibratus/internal/panoptic/client"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
	"os"
	"path/filepath"
	"strings"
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

func TestOfficialCLI(t *testing.T) {
	exe := os.Getenv("TEST_CLI")
	if exe == "" {
		t.Skip("requires extracted release")
	}
	if err := trustedMSI(os.Getenv("TEST_MSI")); err != nil {
		t.Fatal("WinVerifyTrustEx", err)
	}
	root := filepath.Dir(filepath.Dir(exe))
	l := layout{root, exe, filepath.Join(root, "Config", "fibratus.yml")}
	output, err := l.cli("version")
	if err != nil || !versionMatches(string(output)) {
		t.Fatalf("version %v: %q", err, output)
	}
	original, err := os.ReadFile(l.config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = localRules(root); err != nil {
		t.Fatal("stock manifest", err)
	}
	dir, err := staging(root)
	if err != nil {
		t.Fatal(err)
	}
	ruleDir := filepath.Join(dir, "Rules")
	if err = os.Mkdir(ruleDir, 0700); err != nil {
		t.Fatal(err)
	}
	r := client.Rule{ID: "b1d80949-0b0c-4297-aef1-5ee6f7df379a", Name: "Editor opened", Condition: "evt.name = 'CreateProcess' and ps.name ~= 'notepad.exe'", Severity: "low"}
	b, err := renderRule(r)
	if err != nil {
		t.Fatal(err)
	}
	if err = privateWrite(filepath.Join(ruleDir, r.ID+".yml"), b); err != nil {
		t.Fatal(err)
	}
	body, err := renderConfig(original, testOrigin, "ps_"+strings.Repeat("A", 43), filepath.Join(ruleDir, "*.yml"))
	if err != nil {
		t.Fatal("merge", root, err)
	}
	cfg, _, err := readManaged(seal(body), testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inspectRules(root, cfg)
	if err != nil || len(inv.observed) != 135 {
		t.Fatal("inventory", err)
	}
	candidate := filepath.Join(dir, "candidate.yml")
	if err = privateWrite(candidate, seal(body)); err != nil {
		t.Fatal(err)
	}
	output, err = l.cli("rules", "validate", "--config-file", candidate)
	if err != nil || !bytes.Contains(output, []byte("Validation successful")) || !bytes.Contains(output, []byte(r.ID+".yml")) {
		t.Fatalf("stock validation %v: %s", err, output)
	}
}

func TestMachineRootLookupDoesNotInstall(t *testing.T) {
	p, err := parseProfile(strings.NewReader(`{"origin":"https://example.test","root_pem":"` + strings.ReplaceAll(testRoot(t, "Caddy Local Authority - Test Root"), "\n", `\n`) + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if exists, err := machineRoot(p.cert, false); err != nil || exists {
			t.Fatal("unexpected test CA in machine store", err)
		}
	}
}
