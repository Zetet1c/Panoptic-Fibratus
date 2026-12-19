// SPDX-License-Identifier: Apache-2.0

// Package client synchronizes an additive set of process detections. It has no
// command interpreter, executable updates, or general configuration surface.
package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const maxBytes = 256 << 10

type Config struct{ Origin, Token, Hostname, CachePath, Version string }

type Rule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Condition string `json:"condition"`
	Severity  string `json:"severity"`
	Tactic    string `json:"tactic"`
	Technique string `json:"technique"`
}

type bundle struct {
	Hostname string `json:"hostname"`
	PolicyID int64  `json:"policy_id"`
	Version  int64  `json:"version"`
	Rules    []Rule `json:"rules"`
}

type offer struct {
	Bundle string `json:"bundle"`
	Digest string `json:"digest"`
}

type report struct {
	Hostname     string `json:"hostname"`
	Version      string `json:"version"`
	Digest       string `json:"digest"`
	FailedDigest string `json:"failed_digest"`
	Error        string `json:"error"`
}

var (
	condition = regexp.MustCompile(`^evt\.name = '(CreateProcess|TerminateProcess)'( and ps\.(name|parent\.name|exe|cmdline) (=|~=|contains|icontains) '[A-Za-z0-9 ._:/@+,-]{1,120}'){1,7}$`)
	id        = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
	name      = regexp.MustCompile(`^[A-Za-z0-9 ._:/@+(),-]{3,160}$`)
	tactic    = regexp.MustCompile(`^[A-Za-z0-9 -]{0,80}$`)
	technique = regexp.MustCompile(`^(T[0-9]{4}(\.[0-9]{3})?)?$`)
	severity  = regexp.MustCompile(`^(low|medium|high|critical)$`)
	hash      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	invalid   = errors.New("invalid managed rule bundle")
)

// Validate restricts remotely supplied expressions before native parsing.
func Validate(rules []Rule) error {
	if len(rules) > 64 {
		return invalid
	}
	seen := make(map[string]bool)
	for _, r := range rules {
		if !id.MatchString(r.ID) || seen[r.ID] || !name.MatchString(r.Name) ||
			!condition.MatchString(r.Condition) || !tactic.MatchString(r.Tactic) ||
			!technique.MatchString(r.Technique) || !severity.MatchString(r.Severity) {
			return invalid
		}
		seen[r.ID] = true
	}
	return nil
}

func decode(reader io.Reader, out any) error {
	data, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return invalid
	}
	return nil
}

type agent struct {
	cfg     Config
	status  report
	http    *http.Client
	prepare func([]Rule) (func(), error)
}

// Activation cannot fail after prepare has compiled the whole candidate.
// Commit the validated cache first so a failed write never exposes a new set.
func (a *agent) install(o offer, persist bool) string {
	var b bundle
	sum := sha256.Sum256([]byte(o.Bundle))
	if hex.EncodeToString(sum[:]) != o.Digest || decode(strings.NewReader(o.Bundle), &b) != nil ||
		!strings.EqualFold(b.Hostname, a.cfg.Hostname) || b.Rules == nil || Validate(b.Rules) != nil {
		return "invalid"
	}
	if (len(b.Rules) == 0 && (b.PolicyID != 0 || b.Version != 0)) ||
		(len(b.Rules) > 0 && (b.PolicyID <= 0 || b.Version <= 0)) {
		return "invalid"
	}
	activate, err := a.prepare(b.Rules)
	if err != nil || activate == nil {
		return "compile"
	}
	if persist && a.save(o) != nil {
		return "cache"
	}
	activate()
	a.status.Digest = o.Digest
	a.status.FailedDigest = ""
	a.status.Error = ""
	return ""
}

type cached struct {
	Origin string `json:"origin"`
	Offer  offer  `json:"offer"`
}

func (a *agent) save(o offer) error {
	file, err := os.CreateTemp(filepath.Dir(a.cfg.CachePath), ".panoptic-*.tmp")
	if err != nil {
		return err
	}
	path := file.Name()
	defer os.Remove(path)
	err = json.NewEncoder(file).Encode(cached{a.cfg.Origin, o})
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(path, a.cfg.CachePath)
}

func (a *agent) restore() error {
	f, err := os.Open(a.cfg.CachePath)
	if err != nil {
		return err
	}
	defer f.Close()
	var entry cached
	if decode(f, &entry) != nil || entry.Origin != a.cfg.Origin || a.install(entry.Offer, false) != "" {
		return invalid
	}
	return nil
}

// A failed delivery is reported once immediately and retried on the next
// scheduled tick. Never follow redirects carrying a sensor credential.
func (a *agent) exchange(ctx context.Context, ackOnly bool) (bool, error) {
	body, err := json.Marshal(a.status)
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.Origin+"/api/v1/sensor/sync", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.SetBasicAuth("panoptic", a.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, errors.New("synchronization rejected")
	}
	var o offer
	if decode(resp.Body, &o) != nil {
		return false, invalid
	}
	if ackOnly || o.Bundle == "" && o.Digest == "" {
		if !ackOnly {
			a.status.FailedDigest = ""
			a.status.Error = ""
		}
		return false, nil
	}
	if !hash.MatchString(o.Digest) {
		return false, invalid
	}
	if failure := a.install(o, true); failure != "" {
		a.status.FailedDigest = o.Digest
		a.status.Error = failure
	}
	return true, nil
}

func Run(ctx context.Context, cfg Config, prepare func([]Rule) (func(), error)) error {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || cfg.Origin != "https://"+u.Host ||
		cfg.Token == "" || cfg.Hostname == "" || cfg.Version == "" || !filepath.IsAbs(cfg.CachePath) || prepare == nil {
		return errors.New("invalid Panoptic enrollment")
	}
	a := agent{cfg: cfg, prepare: prepare, status: report{Hostname: cfg.Hostname, Version: cfg.Version},
		http: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if err := a.restore(); err != nil && !os.IsNotExist(err) {
		log.Print("Panoptic cache unavailable or rejected. Continuing with local rules.")
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	previous := ""
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			ack, err := a.exchange(ctx, false)
			if ack && err == nil {
				_, err = a.exchange(ctx, true)
			}
			state := a.status.Error
			if err != nil {
				state = "transport"
			}
			if state != previous && ctx.Err() == nil {
				if state != "" {
					log.Printf("Panoptic sync issue (%s). Keeping last good rules.", state)
				} else {
					log.Print("Panoptic synchronization recovered.")
				}
			}
			previous = state
			timer.Reset(time.Minute)
		}
	}
}
