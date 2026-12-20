// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/rabbitstack/fibratus/internal/panoptic/client"
	"go.yaml.in/yaml/v3"
)

// The MSI and the bootstrapper use local, absolute Windows paths. The rule
// directory is constructed locally and cannot be set by the enrollment server.
var (
	additionalRules = regexp.MustCompile(`(?i)^([a-z]:\\(?:[^\\/:*?"<>|]+\\)*Fibratus)\\Panoptic-[a-f0-9]{16}\\Rules\\\*\.yml$`)
	localPath       = regexp.MustCompile(`(?i)^[a-z]:[\\/][^:\r\n]+$`)
	deviceSecret    = regexp.MustCompile(`^ps_[A-Za-z0-9_-]{43}$`)
	badConfig       = errors.New("unsupported Fibratus configuration; review the original locally")
)

// Work on the YAML tree so unrelated settings and comments survive. Viper
// interprets keys case-insensitively and treats dots as section separators.
// Reject ambiguous input before touching the tree or resolving aliases.
func plainYAML(n *yaml.Node, depth int) bool {
	if depth > 64 || n.Anchor != "" || n.Kind == yaml.AliasNode || n.Style&yaml.TaggedStyle != 0 {
		return false
	}
	if n.Kind == yaml.MappingNode {
		seen := make(map[string]bool)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Value == "" ||
				strings.Contains(k.Value, ".") || strings.ToLower(k.Value) != k.Value || seen[k.Value] {
				return false
			}
			seen[k.Value] = true
		}
	}
	for _, child := range n.Content {
		if !plainYAML(child, depth+1) {
			return false
		}
	}
	return true
}

func field(m *yaml.Node, key string) *yaml.Node {
	if m != nil && m.Kind == yaml.MappingNode {
		for i := 0; i < len(m.Content); i += 2 {
			if m.Content[i].Value == key {
				return m.Content[i+1]
			}
		}
	}
	return nil
}

// Add a missing section without coercing a malformed existing value.
func section(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	n := field(m, key)
	if n == nil {
		n = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, n)
	}
	if n.Kind != yaml.MappingNode {
		return nil
	}
	return n
}

func setField(m *yaml.Node, key string, value any) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	n := field(m, key)
	if n == nil {
		n = new(yaml.Node)
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, n)
	}
	var replacement yaml.Node
	if replacement.Encode(value) != nil {
		return false
	}
	replacement.HeadComment, replacement.LineComment, replacement.FootComment = n.HeadComment, n.LineComment, n.FootComment
	*n = replacement
	return true
}

func optionalBool(n *yaml.Node, value string) bool {
	return n == nil || n.Tag == "!!bool" && strings.EqualFold(n.Value, value)
}

func pathsOK(n *yaml.Node) bool {
	if n == nil || n.Tag == "!!null" {
		return true
	}
	if n.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range n.Content {
		if item.Tag != "!!str" || !localPath.MatchString(item.Value) {
			return false
		}
	}
	return true
}

func prepareRules(filters *yaml.Node, glob string) bool {
	rules := section(filters, "rules")
	macros := field(filters, "macros")
	urls := field(rules, "from-urls")
	paths := field(rules, "from-paths")
	if rules == nil || !optionalBool(field(rules, "enabled"), "true") ||
		(macros != nil && macros.Kind != yaml.MappingNode) ||
		!pathsOK(field(macros, "from-paths")) || !pathsOK(paths) ||
		(urls != nil && urls.Tag != "!!null" && (urls.Kind != yaml.SequenceNode || len(urls.Content) != 0)) {
		return false
	}
	if !setField(rules, "enabled", true) {
		return false
	}
	if glob == "" {
		return true
	}
	root := additionalRules.FindStringSubmatch(glob)
	if root == nil {
		return false
	}
	if paths == nil || paths.Tag == "!!null" {
		// v3.1.1 pkg/config/config_windows.go defaults to Bin/../Rules/*.
		// Setting a list replaces this implicit path. Keep macro defaults intact.
		return setField(rules, "from-paths", []string{root[1] + `\Rules\*`, glob})
	}
	paths.Content = append(paths.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: glob})
	return true
}

func renderConfig(existing []byte, origin, credential, ruleGlob string) ([]byte, error) {
	target := origin + "/api/v1/ingest"
	if !validOrigin(origin) || len(target) > 255 || !deviceSecret.MatchString(credential) || len(existing) > 2<<20 {
		return nil, badConfig
	}
	dec := yaml.NewDecoder(bytes.NewReader(existing))
	var document yaml.Node
	if dec.Decode(&document) != nil || len(document.Content) != 1 || dec.Decode(new(yaml.Node)) != io.EOF || !plainYAML(&document, 0) {
		return nil, badConfig
	}
	root := document.Content[0]
	output := field(root, "output")
	if output == nil || output.Kind != yaml.MappingNode || !optionalBool(field(root, "forward"), "false") {
		return nil, badConfig
	}
	// Only replace the stock console sink. Reject custom HTTP settings,
	// including headers, proxies or TLS overrides, even on a disabled sink.
	for i := 0; i < len(output.Content); i += 2 {
		sink := output.Content[i+1]
		if sink.Kind != yaml.MappingNode {
			return nil, badConfig
		}
		switch output.Content[i].Value {
		case "console":
			continue
		case "http":
			if len(sink.Content) != 0 && (len(sink.Content) != 2 || field(sink, "enabled") == nil) {
				return nil, badConfig
			}
		case "elasticsearch", "amqp", "eventlog":
		default:
			return nil, badConfig
		}
		if !optionalBool(field(sink, "enabled"), "false") {
			return nil, badConfig
		}
	}
	httpOutput := map[string]any{"enabled": true, "endpoints": []string{target}, "method": "POST", "serializer": "json", "enable-gzip": true, "timeout": "3s", "username": "panoptic", "password": credential}
	if !prepareRules(section(root, "filters"), ruleGlob) || !setField(root, "forward", false) ||
		!setField(section(root, "event"), "serialize-envs", false) ||
		!setField(section(output, "console"), "enabled", false) || !setField(output, "http", httpOutput) {
		return nil, badConfig
	}
	var result bytes.Buffer
	enc := yaml.NewEncoder(&result)
	enc.SetIndent(2)
	if enc.Encode(&document) != nil || enc.Close() != nil {
		return nil, badConfig
	}
	return result.Bytes(), nil
}

func renderRule(rule client.Rule) ([]byte, error) {
	if err := client.Validate([]client.Rule{rule}); err != nil {
		return nil, err
	}
	labels := map[string]string{"severity": rule.Severity, "panoptic.rule.id": rule.ID}
	if rule.Tactic != "" {
		labels["tactic.name"] = rule.Tactic
	}
	if rule.Technique != "" {
		labels["technique.id"] = rule.Technique
	}
	return yaml.Marshal(map[string]any{
		"id": rule.ID, "name": rule.Name, "version": "1.0.0", "min-engine-version": sensorVersion,
		"condition": rule.Condition, "severity": rule.Severity, "labels": labels,
	})
}
