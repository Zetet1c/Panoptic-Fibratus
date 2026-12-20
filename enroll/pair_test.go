// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func testRoot(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: name}, BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	b, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}))
}

func TestKitProfile(t *testing.T) {
	root := testRoot(t, "Caddy Local Authority - Test Root")
	for _, v := range []struct {
		pem string
		ok  bool
	}{{"", true}, {root, true}, {root + root, false}, {root + "extra", false}, {testRoot(t, "Other CA"), false}} {
		data, _ := json.Marshal(profile{Origin: testOrigin, RootPEM: v.pem})
		p, err := parseProfile(strings.NewReader(string(data)))
		if (err == nil) != v.ok || (v.ok && (p.cert != nil) != (v.pem != "")) {
			t.Fatal("unexpected trust decision", err)
		}
	}
	for _, bad := range []string{`{"origin":"http://example.org"}`, `{"origin":"https://example.org","command":"ignored"}`, `{"origin":"https://example.org"}{}`, strings.Repeat(" ", 16385)} {
		if _, err := parseProfile(strings.NewReader(bad)); err == nil {
			t.Fatal("accepted invalid profile")
		}
	}
}

func TestPrivateRootPairing(t *testing.T) {
	var auth string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/sensor/pair" || r.Method != "POST" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer pa_") {
			t.Error("bad pairing request")
		}
		approved := auth != ""
		if approved && auth != r.Header.Get("Authorization") {
			t.Error("proof changed")
		}
		auth = r.Header.Get("Authorization")
		fmt.Fprintf(w, `{"id":42,"code":"01234567","approved":%t}`, approved)
	}))
	defer s.Close()
	p := profile{Origin: s.URL, cert: s.Certificate()}
	shown := 0
	proof, err := p.pair("lab", func(id int64, c string) {
		if id != 42 || c != "01234567" {
			t.Fatal("incorrect device code")
		}
		shown++
	}, func() {})
	if err != nil || shown != 1 || !strings.HasPrefix(proof, "pa_") {
		t.Fatal("pairing failed", err)
	}
	p.cert = nil
	if _, err = p.pair("lab", func(int64, string) { t.Fatal("untrusted server") }, func() {}); err == nil {
		t.Fatal("unexpected trust")
	}
}

func guidedHTTPS(t *testing.T) {
	path := os.Getenv("PANOPTIC_TEST_PAIR")
	if path == "" {
		t.Skip("use scripts/sync_contract.py")
	}
	p := profile{Origin: os.Getenv("PANOPTIC_TEST_ORIGIN")}
	const h = "paired.example"
	proof, err := p.pair(h, func(id int64, c string) {
		if err := os.WriteFile(path, []byte(c), 0600); err != nil {
			t.Fatal(err)
		}
	}, func() { time.Sleep(150 * time.Millisecond) })
	if err != nil {
		t.Fatal(err)
	}
	if err := checkInvitation(p.Origin, h, proof); err != nil {
		t.Fatal(err)
	}
	d, rules, err := register(p.Origin, h, proof)
	if err != nil || len(rules) != 0 {
		t.Fatal("registration", err)
	}
	if err := d.report(""); err != nil {
		t.Fatal(err)
	}
	if _, err = d.checkin("running", map[string]string{}, "", true); err != nil {
		t.Fatal(err)
	}
}
