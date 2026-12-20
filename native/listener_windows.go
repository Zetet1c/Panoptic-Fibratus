// SPDX-License-Identifier: Apache-2.0

// Package panoptic adds a second, strictly alert-only rule set to the existing
// Fibratus process. It neither modifies local rules nor opens its own event source.
package panoptic

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/rabbitstack/fibratus/internal/panoptic/client"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/filter/fields"
	"github.com/rabbitstack/fibratus/pkg/filter/ql"
	"github.com/rabbitstack/fibratus/pkg/outputs"
	httpout "github.com/rabbitstack/fibratus/pkg/outputs/http"
	"github.com/rabbitstack/fibratus/pkg/rules/action"
	"github.com/rabbitstack/fibratus/pkg/util/hostname"
	"github.com/rabbitstack/fibratus/pkg/util/version"
	log "github.com/sirupsen/logrus"
)

type compiled struct {
	rule   *config.FilterConfig
	filter filter.Filter
}

type ruleSet map[event.Type][]compiled

type Listener struct {
	source   *config.EventSourceConfig
	settings client.Config
	active   atomic.Pointer[ruleSet]
}

var _ event.Listener = (*Listener)(nil)

// New is called only for normal runtime operation with a local rule engine.
// A local, administrator-created marker is required even in the custom build.
func New(cfg *config.Config) *Listener {
	if cfg.ForwardMode || cfg.Filters == nil || !cfg.Filters.Rules.Enabled || cfg.Output.Type != outputs.HTTP {
		return nil
	}
	file := cfg.File()
	if !filepath.IsAbs(file) {
		return nil
	}
	dir := filepath.Dir(file)
	mark, err := os.Lstat(filepath.Join(dir, "panoptic.enabled"))
	if err != nil || !mark.Mode().IsRegular() || mark.Size() != 0 {
		return nil
	}
	out, ok := cfg.Output.Output.(httpout.Config)
	origin, valid := originOf(out)
	if !ok || !valid {
		log.Warn("Panoptic extension inactive: check HTTPS output configuration")
		return nil
	}
	return &Listener{source: &cfg.EventSource, settings: client.Config{
		Origin: origin, Token: out.Password, Hostname: hostname.Get(),
		CachePath: filepath.Join(dir, "panoptic-cache.json"), Version: version.Get(),
	}}
}

func originOf(out httpout.Config) (string, bool) {
	if !out.Enabled || len(out.Endpoints) != 1 || out.Username != "panoptic" || out.Password == "" ||
		out.TLSInsecureSkipVerify || !strings.EqualFold(out.Method, "POST") || out.Serializer != outputs.JSON {
		return "", false
	}
	u, err := url.Parse(out.Endpoints[0])
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.EscapedPath() != "/api/v1/ingest" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", false
	}
	return "https://" + u.Host, true
}

// Start follows successful event-source, aggregator and API initialization.
// Stop cancels outstanding requests and waits for the single synchronization loop.
func (l *Listener) Start() func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := client.Run(ctx, l.settings, l.apply); err != nil && ctx.Err() == nil {
			log.Warn("Panoptic synchronization stopped. Check local enrollment settings")
		}
	}()
	return func() { cancel(); <-done }
}

// Confirm the native parser produced the expected tree, independently of the
// transport's input validation. No remote macros, functions or actions.
func scope(expr ql.Expr) (event.Type, bool) {
	var typ event.Type
	predicates := 0
	var visit func(ql.Expr) bool
	visit = func(node ql.Expr) bool {
		b, ok := node.(*ql.BinaryExpr)
		if !ok {
			return false
		}
		if b.Op == ql.And {
			return visit(b.LHS) && visit(b.RHS)
		}
		lhs, ok := b.LHS.(*ql.FieldLiteral)
		rhs, isString := b.RHS.(*ql.StringLiteral)
		if !ok || !isString || lhs.Arg != "" || rhs.Value == "" {
			return false
		}
		switch lhs.Field {
		case fields.EvtName:
			if typ != event.UnknownType || b.Op != ql.Eq {
				return false
			}
			typ = event.NameToType(rhs.Value)
			return typ == event.CreateProcess || typ == event.TerminateProcess
		case fields.PsName, fields.PsParentName, fields.PsExe, fields.PsCmdline:
			predicates++
			return b.Op == ql.Eq || b.Op == ql.IEq || b.Op == ql.Contains || b.Op == ql.IContains
		}
		return false
	}
	typ = event.UnknownType
	ok := visit(expr) && typ != event.UnknownType && predicates >= 1 && predicates <= 7
	return typ, ok
}

func (l *Listener) apply(rules []client.Rule) (func(), error) {
	if err := client.Validate(rules); err != nil {
		return nil, err
	}
	next := make(ruleSet)
	// Compile against empty macros and only fundamental event/process accessors.
	// ETW never prunes these two event types for an absent local rule. Explicit
	// operator exclusions still take precedence and block the entire candidate.
	cfg := &config.Config{Filters: &config.Filters{}}
	for _, r := range rules {
		f := filter.New(r.Condition, cfg)
		if err := f.Compile(); err != nil || f.IsSequence() {
			return nil, errors.New("native compilation failed")
		}
		typ, ok := scope(f.Expr())
		if !ok || l.source.TestDropMask(typ) {
			return nil, errors.New("unsupported or excluded event scope")
		}
		labels := map[string]string{"panoptic.rule.id": r.ID, "severity": r.Severity}
		if r.Tactic != "" {
			labels["tactic.name"] = r.Tactic
		}
		if r.Technique != "" {
			labels["technique.id"] = r.Technique
		}
		rule := &config.FilterConfig{ID: r.ID, Name: r.Name, Condition: r.Condition, Severity: r.Severity, Labels: labels}
		next[typ] = append(next[typ], compiled{rule: rule, filter: f})
	}
	// Only a fully compiled set becomes visible. In-flight evaluations retain
	// their old snapshot until the event has finished processing.
	return func() { l.active.Store(&next) }, nil
}

func (*Listener) CanEnqueue() bool { return true }

// ProcessEvent runs after local rules. The HTTP event can contain only one
// primary rule identity, so a local match always wins, followed by the first
// matching managed rule. A failed local sender must not drop the HTTP event.
func (l *Listener) ProcessEvent(evt *event.Event) (bool, error) {
	active := l.active.Load()
	if active == nil {
		return false, nil
	}
	candidates := (*active)[evt.Type]
	if len(candidates) == 0 || evt.ContainsMeta(event.RuleNameKey) {
		return false, nil
	}
	cache := filter.AcquireValuerCache()
	defer cache.Release()
	for _, candidate := range candidates {
		if !candidate.filter.EvalWithValuer(evt, cache) {
			continue
		}
		r := candidate.rule
		evt.AddMeta(event.RuleNameKey, r.Name)
		for k, v := range r.Labels {
			evt.AddMeta(event.MetadataKey(k), v)
		}
		ctx := &config.ActionContext{Events: []*event.Event{evt}, Filter: r}
		if err := action.Alert(ctx, r.Name, "Panoptic managed rule matched", r.Severity, []string{"panoptic"}); err != nil {
			log.Warn("Panoptic local alert unavailable. Check configured alert senders")
		}
		return true, nil
	}
	return false, nil
}
