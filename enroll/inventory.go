// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rabbitstack/fibratus/internal/panoptic/client"
	"go.yaml.in/yaml/v3"
)

type signature struct {
	hash      string
	protected bool
}
type inventory struct {
	files    map[string]string // IDs to verified, local stock paths
	observed map[string]string
}

type plan struct {
	Apply    bool
	Disabled []string
	Rules    []client.Rule
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func fingerprint(r client.Rule) string {
	return digest([]byte(strings.Join([]string{r.ID, r.Name, r.Condition, r.Severity, r.Tactic, r.Technique}, "\n")))
}

// Detect local edits before attempting to manage the configuration. Access
// control comes from the file ACL, not from this drift marker.
func seal(content []byte) []byte {
	return append([]byte("# Panoptic 1 "+digest(content)+"\n"), content...)
}

func readManaged(raw []byte, origin string) (*yaml.Node, string, error) {
	_, content, ok := bytes.Cut(raw, []byte("\n"))
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(content))
	if !ok || !bytes.Equal(raw, seal(content)) || dec.Decode(&doc) != nil || dec.Decode(new(yaml.Node)) != io.EOF || len(doc.Content) != 1 {
		return nil, "", badConfig
	}
	root := doc.Content[0]
	http := field(field(root, "output"), "http")
	targets := field(http, "endpoints")
	password := field(http, "password")
	if targets == nil || len(targets.Content) != 1 || targets.Content[0].Value != origin+"/api/v1/ingest" || password == nil || !deviceSecret.MatchString(password.Value) {
		return nil, "", badConfig
	}
	return root, password.Value, nil
}

func localRules(root string) (map[string]string, error) {
	files := map[string]string{}
	dir := filepath.Join(root, "Rules")
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return nil, badConfig
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, badConfig
	}
	for _, entry := range entries {
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		if !entry.Type().IsRegular() || strings.ContainsAny(entry.Name(), "[]*?") {
			return nil, badConfig
		}
		path := filepath.Join(dir, entry.Name())
		raw, err := os.ReadFile(path)
		var r struct {
			ID string `yaml:"id"`
		}
		if err != nil || yaml.Unmarshal(raw, &r) != nil || stock[r.ID].hash != digest(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))) || files[r.ID] != "" {
			return nil, badConfig
		}
		files[r.ID] = path
	}
	if len(files) != len(stock) {
		return nil, badConfig
	}
	return files, nil
}

func customRule(path string) (client.Rule, error) {
	var rule client.Rule
	var y struct {
		ID, Name, Condition, Severity string
		Labels                        map[string]string
	}
	raw, err := os.ReadFile(path)
	if err != nil || yaml.Unmarshal(raw, &y) != nil {
		return rule, badConfig
	}
	rule = client.Rule{ID: y.ID, Name: y.Name, Condition: y.Condition, Severity: y.Severity, Tactic: y.Labels["tactic.name"], Technique: y.Labels["technique.id"]}
	expected, err := renderRule(rule)
	if err != nil || !bytes.Equal(raw, expected) || filepath.Base(path) != rule.ID+".yml" {
		return rule, badConfig
	}
	return rule, nil
}

func ruleSection(root *yaml.Node) *yaml.Node { return field(field(root, "filters"), "rules") }

func inspectRules(root string, config *yaml.Node) (inventory, error) {
	files, err := localRules(root)
	inv := inventory{files, map[string]string{}}
	if err != nil {
		return inv, err
	}
	pattern := filepath.Join(root, "Rules", "*")
	paths := []string{pattern}
	if n := field(ruleSection(config), "from-paths"); n != nil && n.Tag != "!!null" {
		if n.Decode(&paths) != nil {
			return inv, badConfig
		}
	}
	byPath := map[string]string{}
	for id, path := range files {
		byPath[path] = id
	}
	for _, path := range paths {
		switch {
		case path == pattern:
			for id := range files {
				inv.observed[id] = stock[id].hash
			}
		case byPath[path] != "":
			id := byPath[path]
			inv.observed[id] = stock[id].hash
		default:
			match := additionalRules.FindStringSubmatch(path)
			if match == nil || match[1] != root {
				return inv, badConfig
			}
			matches, err := filepath.Glob(path)
			if err != nil || len(matches) == 0 || len(matches) > 64 {
				return inv, badConfig
			}
			for _, file := range matches {
				r, err := customRule(file)
				if err != nil || stock[r.ID].hash != "" || inv.observed[r.ID] != "" {
					return inv, badConfig
				}
				inv.observed[r.ID] = fingerprint(r)
			}
		}
	}
	for id, sig := range stock {
		if sig.protected && inv.observed[id] == "" {
			return inv, badConfig
		}
	}
	return inv, nil
}

// A plan cannot carry a path, executable action, URL or configuration fragment.
func (inv inventory) resolve(p plan) ([]string, bool, error) {
	if !p.Apply || p.Rules == nil || p.Disabled == nil || client.Validate(p.Rules) != nil {
		return nil, false, badConfig
	}
	excluded := map[string]bool{}
	for _, id := range p.Disabled {
		if inv.files[id] == "" || stock[id].protected || excluded[id] {
			return nil, false, badConfig
		}
		excluded[id] = true
	}
	paths := []string{}
	changed := false
	for id, path := range inv.files {
		if !excluded[id] {
			paths = append(paths, path)
		}
		if (inv.observed[id] != "") == excluded[id] {
			changed = true
		}
	}
	for _, r := range p.Rules {
		if inv.files[r.ID] != "" {
			return nil, false, badConfig
		}
		if inv.observed[r.ID] != fingerprint(r) {
			changed = true
		}
	}
	slices.Sort(paths)
	return paths, changed || len(paths)+len(p.Rules) != len(inv.observed), nil
}

func (d device) checkin(service string, observed map[string]string, stage string, managed bool) (plan, error) {
	var p plan
	err := d.post("sensor/check-in", "", map[string]any{"hostname": d.host, "version": sensorVersion, "observed": observed, "error": stage, "managed": managed, "service": service}, &p)
	return p, err
}

// Adoption requires an existing, matching detection-mode Panoptic output.
// Never send credentials to a new origin or take over unrelated rule paths.
func adoption(raw []byte, origin string) (*yaml.Node, string, error) {
	if len(raw) > 2<<20 {
		return nil, "", badConfig
	}
	if bytes.HasPrefix(raw, []byte("# Panoptic 1 ")) {
		_, raw, _ = bytes.Cut(raw, []byte("\n"))
	}
	root, password, err := readManaged(seal(raw), origin)
	if err != nil || !plainYAML(root, 0) || !optionalBool(field(root, "forward"), "false") {
		return nil, "", badConfig
	}
	http := field(field(root, "output"), "http")
	user := field(http, "username")
	if user == nil || user.Value != "panoptic" || field(http, "enabled") == nil || !optionalBool(field(http, "enabled"), "true") {
		return nil, "", badConfig
	}
	rules := ruleSection(root)
	urls := field(rules, "from-urls")
	if rules == nil || !optionalBool(field(rules, "enabled"), "true") || (urls != nil && urls.Tag != "!!null" && (urls.Kind != yaml.SequenceNode || len(urls.Content) > 0)) {
		return nil, "", badConfig
	}
	return root, password, nil
}
