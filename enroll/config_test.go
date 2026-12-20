// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/rabbitstack/fibratus/internal/panoptic/client"
	"go.yaml.in/yaml/v3"
)

const (
	testOrigin  = "https://example.org"
	testGlob    = `C:\Program Files\Fibratus\Panoptic-98a76543210abcde\Rules\*.yml`
	defaultGlob = `C:\Program Files\Fibratus\Rules\*`
	baseConfig  = `# Local preferences
alertsenders:
  eventlog: {enabled: true}
filters:
  rules:
    enabled: true
    from-paths:
  macros:
    from-paths:
event:
  serialize-threads: true
  serialize-envs: false
output:
  console: {enabled: true, format: pretty}
  http: {enabled: false}
  eventlog: {enabled: false}
`
)

func checkConfig(t *testing.T, source []byte, glob string, expected any) {
	t.Helper()
	password := "ps_" + strings.Repeat("A", 43)
	candidate, err := renderConfig(source, testOrigin, password, glob)
	if err != nil {
		t.Fatal(err)
	}
	var before, after map[string]any
	if yaml.Unmarshal(source, &before) != nil || yaml.Unmarshal(candidate, &after) != nil {
		t.Fatal("Invalid YAML")
	}
	// Compare the entire document to the original with just the intended edits.
	before["forward"] = false
	before["event"].(map[string]any)["serialize-envs"] = false
	rules := before["filters"].(map[string]any)["rules"].(map[string]any)
	rules["from-paths"] = expected
	output := before["output"].(map[string]any)
	output["console"].(map[string]any)["enabled"] = false
	output["http"] = map[string]any{
		"enabled": true, "endpoints": []any{testOrigin + "/api/v1/ingest"},
		"method": "POST", "serializer": "json", "enable-gzip": true, "timeout": "3s",
		"username": "panoptic", "password": password,
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("An unrelated setting changed or HTTP output is incomplete")
	}
	if _, err := renderConfig(candidate, testOrigin, password, glob); err == nil {
		t.Fatal("Silently replaced a configured HTTP sink")
	}
}

func TestMergeLocalSettings(t *testing.T) {
	checkConfig(t, []byte(baseConfig), "", nil)
	checkConfig(t, []byte(baseConfig), testGlob, []any{defaultGlob, testGlob})
	custom := strings.Replace(baseConfig, "from-paths:", `from-paths: ['D:\Rules\*.yaml', 'D:\Other\*.yml']`, 1)
	custom = strings.Replace(custom, "from-paths:\n", `from-paths: ['D:\Macros\*.yml']`+"\n", 1)
	checkConfig(t, []byte(custom), testGlob, []any{`D:\Rules\*.yaml`, `D:\Other\*.yml`, testGlob})
}

func TestStockConfiguration(t *testing.T) {
	root := os.Getenv("FIBRATUS_SOURCE")
	if root == "" {
		t.Skip("Set FIBRATUS_SOURCE to the pinned v3.1.1 upstream checkout")
	}
	stock, err := os.ReadFile(filepath.Join(root, "configs", "fibratus.yml"))
	if err != nil {
		t.Fatal(err)
	}
	checkConfig(t, stock, "", nil)
	checkConfig(t, stock, testGlob, []any{defaultGlob, testGlob})
}

func TestDeclinesUnsafeMerge(t *testing.T) {
	password := "ps_" + strings.Repeat("A", 43)
	for _, change := range []string{
		"forward: true", "Forward: true", "output.http.enabled: true", "output: {}",
		"---\nother: true", "extra: &a 1\ncopy: *a", "invalid: [",
		"  elasticsearch: {enabled: true}", "  amqp: {enabled: true}",
		"  null: {enabled: true}",
	} {
		_, err := renderConfig([]byte(baseConfig+change+"\n"), testOrigin, password, "")
		if err == nil || strings.Contains(err.Error(), password) {
			t.Fatalf("Expected safe rejection of %q", change)
		}
	}
	for _, pair := range [][2]string{
		{"http: {enabled: false}", "http: {enabled: true}"},
		{"http: {enabled: false}", "http: {enabled: false, tls-insecure-skip-verify: true}"},
		{"http: {enabled: false}", "http: {enabled: false, headers: {extra: private}}"},
		{"http: {enabled: false}", "http: {enabled: false, endpoints: [https://example.invalid]}"},
		{"from-paths:", "from-urls: [https://example.invalid]"},
		{"from-paths:", `from-paths: ['\\fileserver\shared\*.yml']`},
		{"rules:\n    enabled: true", "rules:\n    enabled: false"},
	} {
		source := strings.Replace(baseConfig, pair[0], pair[1], 1)
		if _, err := renderConfig([]byte(source), testOrigin, password, testGlob); err == nil {
			t.Errorf("Accepted %s", pair[1])
		}
	}
	for _, args := range [][3]string{
		{"http://example.org", password, ""},
		{testOrigin, password + "\n", ""},
		{testOrigin, password, `\\server\private\*.yml`},
	} {
		if _, err := renderConfig([]byte(baseConfig), args[0], args[1], args[2]); err == nil {
			t.Error("Unsafe connection or rule location")
		}
	}
}

func TestRenderAlertOnlyRule(t *testing.T) {
	rule := client.Rule{ID: "b1d80949-0b0c-4297-aef1-5ee6f7df379a", Name: "Editor: opened", Condition: "evt.name = 'CreateProcess' and ps.name ~= 'notepad.exe'", Severity: "low", Tactic: "Execution", Technique: "T1059.001"}
	doc, err := renderRule(rule)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if yaml.Unmarshal(doc, &parsed) != nil || parsed["condition"] != rule.Condition || parsed["min-engine-version"] != "3.1.1" || parsed["name"] != rule.Name || parsed["action"] != nil {
		t.Fatal("Invalid rule")
	}
	labels := parsed["labels"].(map[string]any)
	if labels["severity"] != "low" || labels["tactic.name"] != rule.Tactic || labels["technique.id"] != rule.Technique || labels["panoptic.rule.id"] != rule.ID {
		t.Fatal("Missing rule labels")
	}
	rule.Condition = "evt.name = 'CreateFile'"
	if _, err := renderRule(rule); err == nil {
		t.Fatal("Accepted unsupported rule")
	}
}
