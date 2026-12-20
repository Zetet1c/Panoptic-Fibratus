// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func message(text string, flags uint32) bool {
	title, _ := windows.UTF16PtrFromString("Panoptic | Windows sensor setup")
	body, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return false
	}
	result, err := windows.MessageBox(0, body, title, flags|windows.MB_SETFOREGROUND)
	return err == nil && result == 6 // IDYES
}

// Match the exact certificate in the machine store used by SYSTEM. Never replace
// another root. Add only after local consent AND administrator approval.
func machineRoot(c *x509.Certificate, add bool) (bool, error) {
	name, _ := windows.UTF16PtrFromString("ROOT")
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0,
		windows.CERT_SYSTEM_STORE_LOCAL_MACHINE|windows.CERT_STORE_OPEN_EXISTING_FLAG, uintptr(unsafe.Pointer(name)))
	if err != nil {
		return false, errors.New("cannot open the Local Computer root store")
	}
	defer windows.CertCloseStore(store, 0)
	ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &c.Raw[0], uint32(len(c.Raw)))
	if err != nil {
		return false, errors.New("cannot read the portal certificate")
	}
	defer windows.CertFreeCertificateContext(ctx)
	found, err := windows.CertFindCertificateInStore(store, windows.X509_ASN_ENCODING, 0, windows.CERT_FIND_EXISTING, unsafe.Pointer(ctx), nil)
	if err == nil {
		defer windows.CertFreeCertificateContext(found)
		if !bytes.Equal(c.Raw, unsafe.Slice(found.EncodedCert, found.Length)) {
			return false, errors.New("conflicting Windows root certificate. Contact your administrator")
		}
		return true, nil
	}
	if !add {
		return false, nil
	}
	if windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_NEW, nil) != nil {
		return false, errors.New("Windows blocked the root certificate. Ask your administrator to deploy the verified portal CA")
	}
	return true, nil
}

func guided() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(exe), "panoptic.json")
	if !localPath.MatchString(exe) {
		return errors.New("extract the Windows kit to a local drive before running setup")
	}
	file, err := os.Open(path)
	if err != nil {
		return errors.New("Select Extract All on the Panoptic Windows kit, then open Panoptic-Enroll.exe beside panoptic.json. For token setup use -origin with the trusted HTTPS address")
	}
	p, err := parseProfile(file)
	file.Close()
	if err != nil {
		return err
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		if len(os.Args) > 1 {
			return errors.New("local administrator rights are required")
		}
		verb, _ := windows.UTF16PtrFromString("runas")
		target, _ := windows.UTF16PtrFromString(exe)
		args, _ := windows.UTF16PtrFromString("-guided")
		if windows.ShellExecute(0, verb, target, args, nil, windows.SW_NORMAL) != nil {
			return errors.New("setup requires approval from a local Windows administrator")
		}
		return nil
	}
	if err := preflight(); err != nil {
		return err
	}
	host, err := hostname()
	if err != nil {
		return err
	}
	addRoot := false
	prompt := fmt.Sprintf("Enroll %s with %s?\n\nInstall Fibratus %s if needed, restart its service and send detections and rule inventory to this portal.", host, p.Origin, sensorVersion)
	if p.cert != nil {
		trusted, err := machineRoot(p.cert, false)
		if err != nil {
			return err
		}
		addRoot = !trusted
		if addRoot {
			hash := digest([]byte(p.RootPEM))
			prompt += "\n\nAfter pairing, add the portal CA to Trusted Root Certification Authorities for the entire computer. It can issue certificates for any site.\n\nCompare this file SHA-256 with the trusted admin console or Ubuntu setup output. Choose No unless the address and hash match.\n\n" + hash[:32] + "\n" + hash[32:]
		}
	}
	if !message(prompt, windows.MB_YESNO|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2) {
		return nil
	}
	fmt.Printf("\n  PANOPTIC    Windows sensor setup\n\n  Device   %s\n  Portal   %s\n\n  Checking HTTPS...\n", host, p.Origin)
	proof, err := p.pair(host, func(id int64, code string) {
		fmt.Printf("\n  In Sensor enrollment, select %s request #%d and enter\n\n             %s %s\n\n  Waiting for approval for up to 10 minutes. Leave this window open.\n\n", host, id, code[:4], code[4:])
	}, func() { time.Sleep(4 * time.Second) })
	if err != nil {
		return err
	}
	fmt.Println("  Approved.")
	if addRoot {
		if _, err := machineRoot(p.cert, true); err != nil {
			return err
		}
		fmt.Println("  Added the verified Caddy root to Local Computer.")
	}
	if err := enrollDevice(p.Origin, host, proof, false, true); err != nil {
		return err
	}
	if message("Enable ongoing health checks and rule updates?\n\nThe visible Panoptic Sensor Check-in task runs as SYSTEM every five minutes and restarts Fibratus for approved configuration changes. Choose No for a single inventory report and ongoing detections only.", windows.MB_YESNO|windows.MB_ICONQUESTION) {
		if err := schedule(p.Origin); err != nil {
			return err
		}
		if err := reconcile(p.Origin, host, true); err != nil {
			return err
		}
	}
	message(host+" is enrolled. Open Sensor enrollment to review its check-in. A quiet sensor may have no detections.", windows.MB_ICONINFORMATION)
	return nil
}
