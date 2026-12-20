// SPDX-License-Identifier: Apache-2.0
package main

import (
	"github.com/rabbitstack/fibratus/internal/panoptic/client"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestOriginAndDrift(t *testing.T) {
	for _, s := range []string{"https://a@b", "http://local", "https://a:0", "https://a/path", "https://a?query", "https://a#", "https://a:99999", "https://a\\b"} {
		if validOrigin(s) {
			t.Fatal(s)
		}
	}
	b, err := renderConfig([]byte(baseConfig), testOrigin, "ps_"+strings.Repeat("A", 43), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readManaged(seal(b), testOrigin); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readManaged(seal(b), "https://wrong.local"); err == nil {
		t.Fatal("origin change")
	}
	if _, _, err := readManaged(append(seal(b), ' '), testOrigin); err == nil {
		t.Fatal("local drift")
	}
}
func TestCatalog(t *testing.T) {
	root := os.Getenv("FIBRATUS_SOURCE")
	if root == "" {
		t.Skip("requires stock source")
	}
	if runtime.GOOS != "windows" {
		tmp := t.TempDir()
		if err := os.CopyFS(filepath.Join(tmp, "Rules"), os.DirFS(filepath.Join(root, "rules"))); err != nil {
			t.Fatal(err)
		}
		root = tmp
	}
	files, err := localRules(root)
	if err != nil || len(files) != 134 {
		t.Fatal("cannot verify 134 stock rules", err)
	}
	inv := inventory{files, map[string]string{}}
	var id, protected string
	for uid, s := range stock {
		inv.observed[uid] = s.hash
		if !s.protected {
			id = uid
		} else {
			protected = uid
		}
	}
	p := plan{true, []string{}, []client.Rule{}}
	if _, changed, e := inv.resolve(p); e != nil || changed {
		t.Fatal("unnecessary restart")
	}
	for _, bad := range []string{protected, "other"} {
		p.Disabled = []string{bad}
		if _, _, e := inv.resolve(p); e == nil {
			t.Fatal("accepted invalid override")
		}
	}
	p.Disabled = []string{id}
	if paths, changed, e := inv.resolve(p); e != nil || !changed || len(paths) != 133 {
		t.Fatal("incorrect rule count")
	}
	delete(inv.observed, id)
	if _, changed, e := inv.resolve(p); e != nil || changed {
		t.Fatal("unnecessary restart")
	}
}
func TestHTTPS(t *testing.T) {
	origin := os.Getenv("PANOPTIC_TEST_ORIGIN")
	if origin == "" {
		t.Skip("use scripts/sync_contract.py")
	}
	if err := checkInvitation(origin, "stock.example", os.Getenv("PANOPTIC_TEST_TOKEN")); err != nil {
		t.Fatal(err)
	}
	d, rules, err := register(origin, "stock.example", os.Getenv("PANOPTIC_TEST_TOKEN"))
	if err != nil || len(rules) != 1 {
		t.Fatal("registration", err)
	}
	if err = d.report(""); err != nil {
		t.Fatal(err)
	}
	p, err := d.checkin("running", map[string]string{rules[0].ID: fingerprint(rules[0])}, "", true)
	if err != nil || !p.Apply || len(p.Rules) != 1 || p.Rules[0] != rules[0] || len(p.Disabled) != 0 {
		t.Fatal("incorrect plan", err)
	}
	var result struct{ Accepted, Duplicates, Schema int }
	event := map[string]any{"host": d.host, "timestamp": time.Now().UTC(), "name": "CreateProcess", "category": "process", "meta": map[string]string{"rule.name": rules[0].Name}}
	if err = d.post("ingest", "", []any{event}, &result); err != nil || result.Accepted != 1 {
		t.Fatal("ingestion", err)
	}
	t.Run("pair", guidedHTTPS)
}

func TestAdoptExisting(t *testing.T) {
	secret := "ps_" + strings.Repeat("B", 43)
	raw, err := renderConfig([]byte(baseConfig), testOrigin, secret, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, cred, e := adoption(raw, testOrigin); e != nil || cred != secret {
		t.Fatal("adoption failed", e)
	}
	if _, _, e := adoption(raw, "https://other.invalid"); e == nil {
		t.Fatal("adopted different portal")
	}
	if _, _, e := adoption([]byte(strings.Replace(string(raw), "forward: false", "forward: true", 1)), testOrigin); e == nil {
		t.Fatal("adopted forwarding mode")
	}
}
