// SPDX-License-Identifier: Apache-2.0

package panoptic

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rabbitstack/fibratus/internal/panoptic/client"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/outputs"
	httpout "github.com/rabbitstack/fibratus/pkg/outputs/http"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

func validOutput() httpout.Config {
	return httpout.Config{Enabled: true, Endpoints: []string{"https://lab.example:8443/api/v1/ingest"}, Method: "POST", Serializer: outputs.JSON, Username: "panoptic", Password: "example-only"}
}

func TestLocalOptIn(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_FILE", filepath.Join(dir, "fibratus.yml"))
	cfg := config.NewWithOpts()
	cfg.Filters.Rules.Enabled = true
	out := validOutput()
	cfg.Output = outputs.Config{Type: outputs.HTTP, Output: out}
	if New(cfg) != nil {
		t.Fatal("active without marker")
	}
	marker := filepath.Join(dir, "panoptic.enabled")
	if err := os.WriteFile(marker, []byte("off"), 0600); err != nil {
		t.Fatal(err)
	}
	if New(cfg) != nil {
		t.Fatal("active with nonempty marker")
	}
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	l := New(cfg)
	if l == nil || l.settings.Origin != "https://lab.example:8443" || l.settings.CachePath != filepath.Join(dir, "panoptic-cache.json") {
		t.Fatal("expected an opted-in listener")
	}
	cfg.ForwardMode = true
	if New(cfg) != nil {
		t.Fatal("active in forwarding mode")
	}
	cfg.ForwardMode = false
	cfg.Filters.Rules.Enabled = false
	if New(cfg) != nil {
		t.Fatal("active with rules disabled")
	}
}

func TestOriginPolicy(t *testing.T) {
	for _, endpoint := range []string{"http://lab.example/api/v1/ingest", "https://lab.example/api/v1/other", "https://user@lab.example/api/v1/ingest", "https://lab.example/api/v1/ingest?a=1"} {
		out := validOutput()
		out.Endpoints = []string{endpoint}
		if _, ok := originOf(out); ok {
			t.Errorf("accepted %q", endpoint)
		}
	}
	out := validOutput()
	out.TLSInsecureSkipVerify = true
	if _, ok := originOf(out); ok {
		t.Error("accepted disabled TLS verification")
	}
	out = validOutput()
	out.Endpoints = append(out.Endpoints, out.Endpoints[0])
	if _, ok := originOf(out); ok {
		t.Error("accepted ambiguous origin")
	}
}

func TestManagedLifecycle(t *testing.T) {
	var source config.EventSourceConfig
	source.Init()
	l := &Listener{source: &source}
	rule := client.Rule{ID: "b1d80949-0b0c-4297-aef1-5ee6f7df379a", Name: "Notepad test", Condition: "evt.name = 'CreateProcess' and ps.name ~= 'notepad.exe'", Severity: "low"}
	activate, err := l.apply([]client.Rule{rule})
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, local, want bool) {
		t.Helper()
		evt := &event.Event{Type: event.CreateProcess, Name: "CreateProcess", PS: &pstypes.PS{Name: name}}
		if local {
			evt.AddMeta(event.RuleNameKey, "local")
		}
		matched, err := l.ProcessEvent(evt)
		if err != nil || matched != want {
			t.Fatalf("match=%t, want %t, err=%v", matched, want, err)
		}
		if want && (evt.GetMetaAsString(event.RuleNameKey) != rule.Name || evt.GetMetaAsString("panoptic.rule.id") != rule.ID) {
			t.Fatal("missing managed rule metadata")
		}
		if local && (evt.GetMetaAsString(event.RuleNameKey) != "local" || evt.ContainsMeta("panoptic.rule.id")) {
			t.Fatal("overwrote local rule")
		}
	}
	check("notepad.exe", false, false)
	activate()
	check("NOTEPAD.EXE", false, true)
	check("other.exe", false, false)
	check("notepad.exe", true, false)
	source.SetDropMask(event.TerminateProcess)
	blocked := rule
	blocked.ID = "b1d80949-0b0c-4297-aef1-5ee6f7df379b"
	blocked.Name = "Excluded event"
	blocked.Condition = "evt.name = 'TerminateProcess' and ps.name = 'notepad.exe'"
	if activate, err := l.apply([]client.Rule{rule, blocked}); err == nil || activate != nil {
		t.Fatal("accepted excluded scope")
	}
	check("notepad.exe", false, true)
	clear, err := l.apply(nil)
	if err != nil {
		t.Fatal(err)
	}
	check("notepad.exe", false, true)
	clear()
	check("notepad.exe", false, false)
}
