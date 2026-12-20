// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
)

type profile struct {
	Origin  string `json:"origin"`
	RootPEM string `json:"root_pem"`
	cert    *x509.Certificate
}

func parseProfile(r io.Reader) (profile, error) {
	const limit = 16 << 10
	invalid := errors.New("invalid setup profile. Extract both files from a fresh Windows kit")
	var p profile
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err != nil || len(data) > limit || dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF || !validOrigin(p.Origin) {
		return profile{}, invalid
	}
	if p.RootPEM == "" {
		return p, nil
	}
	block, rest := pem.Decode([]byte(p.RootPEM))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 || len(bytes.TrimSpace(rest)) != 0 ||
		!strings.HasPrefix(p.RootPEM, "-----BEGIN CERTIFICATE-----") || strings.Count(p.RootPEM, "-----BEGIN") != 1 {
		return profile{}, invalid
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !c.IsCA || c.KeyUsage&x509.KeyUsageCertSign == 0 || !strings.HasPrefix(c.Subject.CommonName, "Caddy Local Authority - ") ||
		!bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignatureFrom(c) != nil || time.Now().Before(c.NotBefore) || time.Now().After(c.NotAfter) {
		return profile{}, errors.New("invalid or expired Caddy root. Check the Windows clock and obtain a current kit")
	}
	p.cert = c
	return p, nil
}

var pairingCode = regexp.MustCompile(`^[0-9]{8}$`)

// The code identifies a request in the administrator console. Only the in-memory
// proof can poll it or redeem the resulting single-use grant.
func (p profile) pair(host string, display func(int64, string), wait func()) (string, error) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return "", err
	}
	proof := "pa_" + base64.RawURLEncoding.EncodeToString(key[:])
	var roots *x509.CertPool
	if p.cert != nil {
		roots = x509.NewCertPool()
		roots.AddCert(p.cert)
	}
	d := device{origin: p.Origin, host: host}
	request := map[string]string{"hostname": host, "version": sensorVersion}
	var requestID int64
	code := ""
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		var result struct {
			ID       int64
			Code     string
			Approved bool
		}
		if err := d.postWithRoots("sensor/pair", proof, request, &result, roots); err != nil {
			return "", err
		}
		if result.ID < 1 || !pairingCode.MatchString(result.Code) || (code != "" && (code != result.Code || result.ID != requestID)) || (code == "" && result.Approved) {
			return "", errors.New("unexpected pairing response. Restart setup with a fresh kit")
		}
		if result.Approved {
			return proof, nil
		}
		if code == "" {
			code = result.Code
			requestID = result.ID
			display(requestID, code)
		}
		wait()
	}
	return "", errors.New("approval timed out after ten minutes. Run setup again to get a new code")
}
