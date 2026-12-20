// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rabbitstack/fibratus/internal/panoptic/client"
)

const (
	sensorVersion = "3.1.1"
	msiURL        = "https://github.com/rabbitstack/fibratus/releases/download/v3.1.1/fibratus-3.1.1-amd64.msi"
	msiSHA256     = "d30003c8b7631d204e5b293965d3bf8e0f0f80f99ca0141f90782e39279b48f2"
)

var invite = regexp.MustCompile(`^p[ea]_[a-zA-Z0-9_-]{43}$`)
var authority = regexp.MustCompile(`^https://([a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\])(:[0-9]+)?$`)

func validOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || !authority.MatchString(origin) || u.Hostname() == "" || len(origin+"/api/v1/ingest") > 255 {
		return false
	}
	if u.Port() != "" {
		n, e := strconv.Atoi(u.Port())
		if e != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

type device struct{ origin, host, password string }

func (d device) post(path, token string, body, out any) error {
	return d.postWithRoots(path, token, body, out, nil)
}

func (d device) postWithRoots(path, token string, body, out any, roots *x509.CertPool) error {
	if !validOrigin(d.origin) || (token == "" && !deviceSecret.MatchString(d.password)) || (token != "" && !invite.MatchString(token)) {
		return errors.New("invalid sensor settings")
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", d.origin+"/api/v1/"+path, bytes.NewReader(data))
	if err != nil {
		return errors.New("invalid portal origin")
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	} else {
		req.SetBasicAuth("panoptic", d.password)
	}
	hc := http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if roots != nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		defer tr.CloseIdleConnections()
		hc.Transport = tr
	}
	res, err := hc.Do(req)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		var dnsErr *net.DNSError
		switch {
		case errors.As(err, &certErr):
			return errors.New("portal certificate verification failed. Check the portal address, clock and trusted root. If the portal was rebuilt, download a fresh kit")
		case errors.As(err, &dnsErr):
			return errors.New("cannot resolve the portal name. Check private DNS or the VPN")
		default:
			return errors.New("cannot reach the HTTPS portal. Check the VPN, firewall and portal address")
		}
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		if token != "" {
			switch res.StatusCode {
			case 410:
				return errors.New("pairing denied, revoked or expired. Confirm with your administrator before running setup again")
			case 429:
				return errors.New("portal is busy. Wait a minute and start setup again")
			case 401:
				return errors.New("enrollment token expired, revoked or used; create another in Sensor enrollment")
			case 409:
				return errors.New("host already exists; for an existing Panoptic detection host use the adoption command")
			case 403:
				return errors.New("portal denied access; check the allowed sensor network and HTTPS settings")
			case 404:
				return errors.New("update the portal and its sensor routes to match this helper")
			}
		}
		return fmt.Errorf("portal rejected %s (HTTP %d)", path, res.StatusCode)
	}
	const limit = 256 << 10
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err != nil || len(b) > limit || dec.Decode(out) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid portal response")
	}
	return nil
}

func register(origin, host, token string) (device, []client.Rule, error) {
	var key [32]byte
	if !invite.MatchString(token) {
		return device{}, nil, errors.New("invalid enrollment token format")
	}
	if _, err := rand.Read(key[:]); err != nil {
		return device{}, nil, err
	}
	d := device{origin, host, "ps_" + base64.RawURLEncoding.EncodeToString(key[:])}
	var reply struct {
		ID                int64
		Hostname, Version string
		Policy            int64 `json:"policy_id"`
		Revision          int64 `json:"policy_version"`
		Rules             []client.Rule
	}
	err := d.post("sensor/enroll", token, map[string]string{"hostname": host, "version": sensorVersion, "credential": d.password}, &reply)
	if err != nil {
		return device{}, nil, err
	}
	if reply.ID < 1 || !strings.EqualFold(host, reply.Hostname) || reply.Version != sensorVersion || reply.Rules == nil || reply.Policy < 0 || reply.Revision < 0 || (reply.Policy == 0) != (len(reply.Rules) == 0) || (reply.Revision == 0) != (len(reply.Rules) == 0) || client.Validate(reply.Rules) != nil {
		return device{}, nil, errors.New("invalid enrollment response")
	}
	return d, reply.Rules, nil
}
func (d device) report(stage string) error {
	status := "configured"
	if stage != "" {
		status = "failed"
	}
	var ack struct{ OK bool }
	if err := d.post("sensor/enrollment-status", "", map[string]string{"hostname": d.host, "status": status, "error": stage}, &ack); err != nil {
		return err
	}
	if !ack.OK {
		return errors.New("setup status unconfirmed")
	}
	return nil
}

func checkInvitation(origin, host, token string) error {
	if !invite.MatchString(token) {
		return errors.New("invalid enrollment token format")
	}
	var ack struct{ OK bool }
	d := device{origin: origin, host: host}
	if err := d.post("sensor/preflight", token, map[string]string{"hostname": host}, &ack); err != nil {
		return err
	}
	if !ack.OK {
		return errors.New("portal preflight failed")
	}
	return nil
}
