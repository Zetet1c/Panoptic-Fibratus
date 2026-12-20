// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"flag"
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/term"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func hostname() (string, error) {
	var b [1024]uint16
	n := uint32(len(b))
	if windows.GetComputerNameEx(7, &b[0], &n) == nil && n > 0 {
		return windows.UTF16ToString(b[:]), nil
	}
	return os.Hostname()
}

func readToken(path string) (string, error) {
	if path == "" {
		fmt.Print("Enrollment token (hidden): ")
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		return strings.TrimSpace(string(b)), err
	}
	if !filepath.IsAbs(path) || !localPath.MatchString(path) {
		return "", errors.New("use a protected local token file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot open token file")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil || len(b) > 128 {
		return "", errors.New("invalid token file")
	}
	return strings.TrimSpace(string(b)), nil
}

func run() error {
	origin := flag.String("origin", "", "trusted HTTPS portal origin")
	file := flag.String("token-file", "", "absolute path to administrator-protected token")
	confirm := flag.Bool("confirm", false, "approve installation without a prompt")
	version := flag.Bool("version", false, "show version")
	existing := flag.Bool("adopt", false, "validate and manage a stock sensor already forwarding detections to this portal")
	managed := flag.Bool("managed", false, "opt into a visible five-minute Windows task for health and scoped rule updates")
	sync := flag.Bool("sync", false, "check service and apply approved endpoint rules once")
	flag.Parse()
	if *version {
		fmt.Println("Panoptic Enroll 0.2.0-rc.2 / Fibratus", sensorVersion)
		return nil
	}
	if flag.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	if *origin == "" && !*confirm && !*sync {
		fmt.Print("Trusted Panoptic HTTPS origin: ")
		fmt.Scanln(origin)
	}
	*origin = strings.TrimSuffix(*origin, "/")
	if !validOrigin(*origin) {
		return errors.New("expected https://hostname with optional port")
	}
	host, err := hostname()
	if err != nil {
		return err
	}
	if *existing {
		if *sync || *file != "" || !windows.GetCurrentProcessToken().IsElevated() {
			return errors.New("run adoption elevated without sync or an enrollment token")
		}
		if !*confirm {
			fmt.Printf("Adopt the existing Panoptic configuration for %s at %s, verify rule inventory and restart Fibratus? [y/N] ", host, *origin)
			var answer string
			fmt.Scanln(&answer)
			if !strings.EqualFold(answer, "y") {
				return errors.New("cancelled")
			}
		}
		if err := adopt(*origin, host); err != nil {
			return err
		}
		return finish(*origin, host, *managed, *confirm)
	}
	if *sync {
		if *managed || *file != "" || !windows.GetCurrentProcessToken().IsElevated() {
			return errors.New("run sync elevated without an enrollment token")
		}
		return reconcile(*origin, host, true)
	}
	if err := preflight(); err != nil {
		return err
	}
	if !*confirm {
		fmt.Printf("Enroll %s with %s, install Fibratus %s if absent, send detections and rule inventory, and restart the service? [y/N] ", host, *origin, sensorVersion)
		var answer string
		fmt.Scanln(&answer)
		if !strings.EqualFold(answer, "y") {
			return errors.New("cancelled")
		}
	}
	token, err := readToken(*file)
	if err != nil {
		return err
	}
	return enrollDevice(*origin, host, token, *managed, *confirm)
}

func enrollDevice(origin, host, token string, managed, confirm bool) error {
	fmt.Println("Checking the portal, hostname and authorization...")
	if err := checkInvitation(origin, host, token); err != nil {
		return err
	}
	if err := ensureSensor(); err != nil {
		return err
	}
	fmt.Println("Registering with Panoptic...")
	d, rules, err := register(origin, host, token)
	if err != nil {
		return err
	}
	fmt.Println("Validating settings and restarting the Windows service...")
	stage, err := install(origin, d.password, rules)
	if reportErr := d.report(stage); reportErr != nil {
		fmt.Println("Unable to report setup result:", reportErr)
	}
	if err != nil {
		return err
	}
	return finish(origin, host, managed, confirm)
}

func finish(origin, host string, managed, confirm bool) error {
	fmt.Println("Enrolled. Check Telemetry for the first matching event.")
	if err := reconcile(origin, host, false); err != nil {
		return err
	}
	if !confirm && !managed {
		fmt.Print("Enable managed rules? The visible Panoptic Sensor Check-in task runs as SYSTEM every 5 minutes and restarts Fibratus on approved changes. [y/N] ")
		var answer string
		fmt.Scanln(&answer)
		managed = strings.EqualFold(answer, "y")
	}
	if managed {
		if err := schedule(origin); err != nil {
			return err
		}
		return reconcile(origin, host, true)
	}
	return nil
}
func main() {
	if len(os.Args) == 1 || (len(os.Args) == 2 && os.Args[1] == "-guided") {
		if err := guided(); err != nil {
			message(err.Error(), windows.MB_ICONERROR)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
