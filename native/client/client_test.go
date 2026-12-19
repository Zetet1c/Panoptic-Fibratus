// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture() Rule {
	return Rule{ID: "b1d80949-0b0c-4297-aef1-5ee6f7df379a", Name: "Editor opened", Condition: "evt.name = 'CreateProcess' and ps.name ~= 'notepad.exe'", Severity: "low"}
}

func wrap(b bundle) offer {
	data, _ := json.Marshal(b)
	sum := sha256.Sum256(data)
	return offer{string(data), hex.EncodeToString(sum[:])}
}

func TestAllowedRules(t *testing.T) {
	r := fixture()
	if err := Validate([]Rule{r}); err != nil {
		t.Fatal(err)
	}
	if Validate([]Rule{r, r}) == nil {
		t.Fatal("duplicate ID")
	}
	for _, bad := range []string{"evt.name = 'CreateProcess'", "evt.name = 'CreateFile' and ps.name = 'app.exe'", r.Condition + " or ps.name = 'app.exe'", r.Condition + " and ps.name = upper('app.exe')", r.Condition + "\n"} {
		r.Condition = bad
		if Validate([]Rule{r}) == nil {
			t.Fatal("accepted unsupported expression")
		}
	}
}

func TestInstallAndRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.json")
	active := -1
	reject := false
	cfg := Config{Origin: "https://console.example", Hostname: "LAB", CachePath: path}
	prepare := func(rules []Rule) (func(), error) {
		if reject {
			return nil, invalid
		}
		return func() { active = len(rules) }, nil
	}
	a := agent{cfg: cfg, prepare: prepare}
	first := wrap(bundle{"lab", 1, 1, []Rule{fixture()}})
	if a.install(first, true) != "" || active != 1 {
		t.Fatal("first activation failed")
	}
	reject = true
	later := wrap(bundle{"lab", 1, 2, []Rule{fixture()}})
	if a.install(later, true) != "compile" {
		t.Fatal("missing compile error")
	}
	reject = false
	a.cfg.CachePath = filepath.Join(path, "bad")
	if a.install(later, true) != "cache" {
		t.Fatal("missing cache error")
	}
	if a.status.Digest != first.Digest || active != 1 {
		t.Fatal("lost working rules")
	}
	active = -1
	restart := agent{cfg: cfg, prepare: prepare}
	if err := restart.restore(); err != nil || active != 1 || restart.status.Digest != first.Digest {
		t.Fatal("offline recovery failed", err)
	}
	restart.cfg.Origin = "https://different.example"
	if restart.restore() == nil {
		t.Fatal("foreign cache accepted")
	}
	restart.cfg = cfg
	for _, bad := range []offer{
		{first.Bundle, later.Digest},
		wrap(bundle{"another", 1, 1, []Rule{fixture()}}),
		wrap(bundle{"lab", 1, 1, []Rule{}}),
		wrap(bundle{"lab", 0, 0, nil}),
	} {
		if restart.install(bad, true) != "invalid" {
			t.Fatal("bad activation")
		}
	}
	clear := wrap(bundle{"lab", 0, 0, []Rule{}})
	if restart.install(clear, true) != "" || active != 0 {
		t.Fatal("clear failed")
	}
	active = -1
	if restart.restore() != nil || active != 0 {
		t.Fatal("clear did not survive restart")
	}
}

func TestExchange(t *testing.T) {
	var active bool
	next := wrap(bundle{"lab", 1, 1, []Rule{fixture()}})
	reports := make(chan report, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pw, ok := r.BasicAuth()
		if !ok || user != "panoptic" || pw != "test-only" || r.Method != "POST" || r.URL.Path != "/api/v1/sensor/sync" {
			t.Error("bad request")
		}
		var s report
		if err := decode(r.Body, &s); err != nil {
			t.Error(err)
		}
		reports <- s
		if s.Digest == next.Digest {
			json.NewEncoder(w).Encode(offer{})
			return
		}
		json.NewEncoder(w).Encode(next)
	}))
	defer server.Close()
	a := agent{cfg: Config{Origin: server.URL, Token: "test-only", Hostname: "lab", CachePath: filepath.Join(t.TempDir(), "state")}, http: server.Client(), status: report{Hostname: "lab", Version: "3.1.1"}, prepare: func([]Rule) (func(), error) { return func() { active = true }, nil }}
	if ack, err := a.exchange(context.Background(), false); !ack || err != nil || !active {
		t.Fatal("exchange failed", err)
	}
	if _, err := a.exchange(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if (<-reports).Digest != "" || (<-reports).Digest != next.Digest {
		t.Fatal("premature or missing acknowledgment")
	}
}

func TestStrictEnvelope(t *testing.T) {
	for _, data := range []string{`{"extra":true}`, `{}{}`, strings.Repeat(" ", maxBytes) + "{}"} {
		if decode(strings.NewReader(data), &offer{}) == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if Run(context.Background(), Config{Origin: "http://localhost"}, nil) == nil {
		t.Fatal("HTTP accepted")
	}
}

// The test driver supplies a temporary TLS server and enrollment. Never target
// an external installation or read an operator's permanent configuration.
func TestLocalContract(t *testing.T) {
	origin := os.Getenv("PANOPTIC_TEST_ORIGIN")
	if origin == "" {
		t.Skip("requires scripts/sync_contract.py")
	}
	if !strings.HasPrefix(origin, "https://127.0.0.1:") {
		t.Fatal("loopback only")
	}
	cfg := Config{origin, os.Getenv("PANOPTIC_TEST_TOKEN"), "lab.example", filepath.Join(t.TempDir(), "state"), "3.1.1"}
	a := agent{cfg: cfg, status: report{Hostname: cfg.Hostname, Version: cfg.Version}, http: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	activated := false
	a.prepare = func(rules []Rule) (func(), error) {
		if len(rules) != 1 || rules[0].Name != "Editor opened" {
			return nil, fmt.Errorf("bad rule")
		}
		return func() { activated = true }, nil
	}
	if ack, err := a.exchange(context.Background(), false); err != nil || !ack || !activated {
		t.Fatal("activation failed", err, a.status.Error)
	}
	if _, err := a.exchange(context.Background(), true); err != nil {
		t.Fatal("acknowledgment failed", err)
	}
}
