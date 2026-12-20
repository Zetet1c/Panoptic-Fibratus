// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"github.com/rabbitstack/fibratus/internal/panoptic/client"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type layout struct {
	root, exe, config string
}

func installation() (layout, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil || !filepath.IsAbs(base) {
		return layout{}, errors.New("cannot locate 64-bit Program Files")
	}
	root := filepath.Join(base, "Fibratus")
	return layout{root, filepath.Join(root, "Bin", "fibratus.exe"), filepath.Join(root, "Config", "fibratus.yml")}, nil
}

// The upstream MSI registers an automatic LocalSystem service with no arguments.
// An alternate image or configuration location requires manual onboarding.
func stockService(cfg mgr.Config, exe string) bool {
	return cfg.ServiceType == windows.SERVICE_WIN32_OWN_PROCESS &&
		cfg.StartType == mgr.StartAutomatic &&
		strings.EqualFold(cfg.ServiceStartName, "LocalSystem") &&
		(strings.EqualFold(cfg.BinaryPathName, exe) || strings.EqualFold(cfg.BinaryPathName, `"`+exe+`"`))
}

func versionMatches(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		cols := strings.Fields(strings.NewReplacer("│", " ", "|", " ").Replace(line))
		if len(cols) == 2 && cols[0] == "Version" {
			return cols[1] == sensorVersion
		}
	}
	return false
}

// Run only the locally installed CLI at the fixed service location. Never echo
// stdout/stderr from validation because it can contain configuration values.
func (l layout) cli(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, l.exe, args...)
	cmd.Dir = filepath.Dir(l.exe)
	return cmd.Output()
}

func (l layout) inspect() (*mgr.Service, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, errors.New("unable to access the Windows Service Control Manager")
	}
	defer manager.Disconnect()
	s, err := manager.OpenService("Fibratus")
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		if _, e := os.Lstat(l.root); !os.IsNotExist(e) {
			return nil, errors.New("Fibratus directory already exists without a registered service; review it manually")
		}
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("unable to inspect Fibratus service")
	}
	for _, name := range []string{l.root, filepath.Dir(l.exe), filepath.Dir(l.config), l.exe, l.config} {
		path, err := windows.UTF16PtrFromString(name)
		if err != nil {
			s.Close()
			return nil, errors.New("invalid installation path")
		}
		attrs, err := windows.GetFileAttributes(path)
		if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			s.Close()
			return nil, errors.New("missing or redirected Fibratus installation files; review manually")
		}
	}
	cfg, err := s.Config()
	if err != nil || !stockService(cfg, l.exe) {
		s.Close()
		return nil, errors.New("only the default Windows MSI service is supported")
	}
	status, err := s.Query()
	if err != nil || status.State != svc.Running {
		s.Close()
		return nil, errors.New("Fibratus must be running before enrollment")
	}
	out, err := l.cli("version")
	if err != nil || !versionMatches(string(out)) {
		s.Close()
		return nil, errors.New("unsupported Fibratus version; no automatic upgrades or downgrades")
	}
	return s, nil
}

func preflight() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run from an elevated Windows terminal")
	}
	var process, native uint16
	const amd64 = 0x8664
	if runtime.GOARCH != "amd64" || windows.IsWow64Process2(windows.CurrentProcess(), &process, &native) != nil || native != amd64 {
		return errors.New("requires 64-bit x86 Windows 10 version 1709 or later")
	}
	l, err := installation()
	if err != nil {
		return err
	}
	s, err := l.inspect()
	if err != nil || s == nil {
		return err
	}
	defer s.Close()
	original, err := os.ReadFile(l.config)
	if err != nil {
		return errors.New("cannot read existing Fibratus configuration")
	}
	candidate, err := renderConfig(original, "https://example.invalid", "ps_"+strings.Repeat("A", 43), "")
	if err != nil {
		return errors.New("existing configuration requires manual review before enrollment")
	}
	root, _, err := readManaged(seal(candidate), "https://example.invalid")
	if err != nil {
		return err
	}
	if _, err := inspectRules(l.root, root); err != nil {
		return errors.New("review existing rules before token enrollment; expected the stock 3.1.1 pack")
	}
	return nil
}

// Apply a protected DACL at creation, before writing any sensitive bytes.
// Moving the candidate on the same volume retains the protected file DACL.
func privateAttributes(directory bool) (*windows.SecurityAttributes, error) {
	sddl := "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	if directory {
		sddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

func staging(parent string) (string, error) {
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	name := filepath.Join(parent, "Panoptic-"+hex.EncodeToString(id[:]))
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	sa, err := privateAttributes(true)
	if err != nil {
		return "", err
	}
	if err = windows.CreateDirectory(path, sa); err != nil {
		return "", err
	}
	return name, nil
}

func privateWrite(name string, content []byte) error {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	sa, err := privateAttributes(false)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(path, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), name)
	_, err = f.Write(content)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func trustedMSI(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	data := &windows.WinTrustData{
		Size:             uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:         windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_WHOLECHAIN,
		ProvFlags:        windows.WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
		UnionChoice:      windows.WTD_CHOICE_FILE,
		StateAction:      windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&windows.WinTrustFileInfo{
			Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p,
		}),
	}
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	return errors.Join(err, windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data))
}

func releaseRedirect(req *http.Request, via []*http.Request) error {
	// GitHub sends release assets to a short-lived CDN URL. This HTTP client
	// never carries an enrollment credential and never logs signed asset URLs.
	u := req.URL
	if len(via) <= 3 && u.Scheme == "https" && u.User == nil &&
		(u.Host == "release-assets.githubusercontent.com" || u.Host == "objects.githubusercontent.com") {
		return nil
	}
	return errors.New("unexpected MSI redirect")
}

func installMSI(base string) error {
	dir, err := staging(base)
	if err != nil {
		return errors.New("cannot create protected MSI directory")
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "fibratus.msi")
	httpClient := &http.Client{Timeout: 5 * time.Minute, CheckRedirect: releaseRedirect}
	res, err := httpClient.Get(msiURL)
	if err != nil {
		return errors.New("cannot download the pinned Fibratus MSI from GitHub")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("Fibratus MSI download returned HTTP %d", res.StatusCode)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("unable to stage Fibratus MSI")
	}
	const maxSize = 256 << 20
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(res.Body, maxSize+1))
	if closeErr := f.Close(); err != nil || closeErr != nil || n > maxSize || !strings.EqualFold(hex.EncodeToString(sum.Sum(nil)), msiSHA256) {
		return errors.New("incomplete MSI or unexpected SHA-256 digest")
	}
	if trustedMSI(path) != nil {
		return errors.New("Windows could not verify the Fibratus MSI publisher signature")
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return errors.New("cannot locate Windows Installer")
	}
	cmd := exec.Command(filepath.Join(sys, "msiexec.exe"), "/i", path, "/qn", "/norestart")
	cmd.Dir = dir
	if err = cmd.Run(); err != nil {
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 3010 {
			return errors.New("Fibratus installation requires a reboot; finish onboarding manually")
		}
		return errors.New("Windows Installer could not install Fibratus; inspect Windows Event Log")
	}
	return nil
}

func waitService(s *mgr.Service, want svc.State) error {
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		state, err := s.Query()
		if err != nil {
			return err
		}
		if state.State == want {
			return nil
		}
		if want == svc.Running && state.State == svc.Stopped {
			break
		}
	}
	return errors.New("Fibratus failed to reach expected service state")
}

func restartSensor(s *mgr.Service) error {
	state, err := s.Query()
	if err != nil {
		return err
	}
	if state.State != svc.Stopped {
		if state.State != svc.StopPending {
			if _, err = s.Control(svc.Stop); err != nil {
				return err
			}
		}
		if err = waitService(s, svc.Stopped); err != nil {
			return err
		}
	}
	if err = s.Start(); err != nil {
		return err
	}
	if err = waitService(s, svc.Running); err != nil {
		return err
	}
	// 3.1.1 reports Running before its engine finishes initializing.
	time.Sleep(5 * time.Second)
	return waitService(s, svc.Running)
}

// The original remains untouched until the whole candidate validates.
// Keep a protected backup even after successful activation.
func activate(config, dir string, original []byte, restart func() error) (string, error) {
	current, err := os.ReadFile(config)
	if err != nil || !bytes.Equal(current, original) {
		return "config", errors.New("configuration changed during setup; stopped before replacement")
	}
	if err = privateWrite(filepath.Join(dir, "fibratus.yml.bak"), original); err != nil {
		return "config", errors.New("unable to save a protected backup")
	}
	if err = os.Rename(filepath.Join(dir, "candidate.yml"), config); err != nil {
		return "config", errors.New("unable to replace the active configuration")
	}
	if restart() == nil {
		return "", nil
	}
	rollback := filepath.Join(dir, "restore.yml")
	if privateWrite(rollback, original) != nil || os.Rename(rollback, config) != nil || restart() != nil {
		return "service", fmt.Errorf("recovery needs administrator review; protected backup in %s", dir)
	}
	return "service", errors.New("service failed to start with new settings; previous configuration restored")
}

func install(origin, credential string, rules []client.Rule) (string, error) {
	if err := client.Validate(rules); err != nil {
		return "validate", errors.New("unsupported enrollment rules")
	}
	l, err := installation()
	if err != nil {
		return "install", err
	}
	s, err := l.inspect()
	if err != nil {
		return "install", err
	}
	if s == nil {
		return "install", errors.New("Fibratus service not found after preflight")
	}
	defer s.Close()
	original, err := os.ReadFile(l.config)
	if err != nil {
		return "config", errors.New("cannot read Fibratus configuration")
	}
	dir, err := staging(l.root)
	if err != nil {
		return "config", errors.New("cannot create protected configuration directory")
	}
	return stageConfig(l, s, dir, original, rules, func(glob string) ([]byte, error) { return renderConfig(original, origin, credential, glob) })
}

func stageConfig(l layout, s *mgr.Service, dir string, original []byte, rules []client.Rule, render func(string) ([]byte, error)) (string, error) {
	// Retain any backup and its adjacent rule files once activation starts.
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(dir)
		}
	}()
	glob := ""
	if len(rules) > 0 {
		ruleDir := filepath.Join(dir, "Rules")
		if os.Mkdir(ruleDir, 0700) != nil {
			return "config", errors.New("cannot prepare policy directory")
		}
		glob = filepath.Join(ruleDir, "*.yml")
		for _, rule := range rules {
			yaml, err := renderRule(rule)
			if err != nil || privateWrite(filepath.Join(ruleDir, rule.ID+".yml"), yaml) != nil {
				return "config", errors.New("unable to stage policy rules")
			}
		}
	}
	data, err := render(glob)
	if err != nil {
		return "config", errors.New("configuration requires manual review")
	}
	candidate := filepath.Join(dir, "candidate.yml")
	if privateWrite(candidate, seal(data)) != nil {
		return "config", errors.New("unable to write protected candidate")
	}
	defer os.Remove(candidate)
	out, err := l.cli("rules", "validate", "--config-file", candidate)
	if err != nil || !bytes.Contains(out, []byte("Validation successful")) {
		return "validate", errors.New("native rule validation failed; existing configuration unchanged")
	}
	for _, r := range rules {
		if !bytes.Contains(out, []byte(r.ID+".yml")) {
			return "validate", errors.New("native validation did not load every policy file")
		}
	}
	keep = true
	return activate(l.config, dir, original, func() error { return restartSensor(s) })
}

// Re-read the installed configuration after activation, including rollback.
// Check-in is also useful for a stopped sensor, which never receives a plan.
func reconcile(origin, host string, managed bool) error {
	l, err := installation()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(l.config)
	if err != nil {
		return badConfig
	}
	root, password, err := readManaged(raw, origin)
	if err != nil {
		return err
	}
	d := device{origin, host, password}
	s, err := l.inspect()
	if err != nil || s == nil {
		service := "unknown"
		if m, e := mgr.Connect(); e == nil {
			defer m.Disconnect()
			if h, e := m.OpenService("Fibratus"); e == nil {
				defer h.Close()
				if st, e := h.Query(); e == nil && st.State == svc.Stopped {
					service = "stopped"
				}
			}
		}
		_, reportErr := d.checkin(service, nil, "service", managed)
		return errors.Join(errors.New("cannot confirm running stock service"), reportErr)
	}
	defer s.Close()
	inv, err := inspectRules(l.root, root)
	if err != nil {
		_, reportErr := d.checkin("running", nil, "inventory", managed)
		return errors.Join(errors.New("rule inventory differs from the supported stock layout; no changes made"), reportErr)
	}
	p, err := d.checkin("running", inv.observed, "", managed)
	if err != nil || !managed {
		return err
	}
	paths, changed, err := inv.resolve(p)
	if err != nil {
		return errors.New("rejected unsupported rule plan")
	}
	if !changed {
		return nil
	}
	dir, err := staging(l.root)
	if err != nil {
		return badConfig
	}
	stage, applyErr := stageConfig(l, s, dir, raw, p.Rules, func(glob string) ([]byte, error) {
		if len(p.Disabled) == 0 {
			paths = []string{filepath.Join(l.root, "Rules", "*")}
		}
		if glob != "" {
			paths = append(paths, glob)
		}
		if !setField(ruleSection(root), "from-paths", paths) {
			return nil, badConfig
		}
		return yaml.Marshal(root)
	})
	if applyErr != nil {
		_, reportErr := d.checkin("unknown", nil, stage, true)
		return errors.Join(applyErr, reportErr)
	}
	current, err := os.ReadFile(l.config)
	if err != nil {
		return badConfig
	}
	root, _, err = readManaged(current, origin)
	if err != nil {
		return err
	}
	actual, err := inspectRules(l.root, root)
	if err != nil {
		return err
	}
	_, err = d.checkin("running", actual.observed, "", true)
	return err
}

// This separate, local administrator decision is never part of a portal response.
// Only a protected copy of this executable is scheduled. No tokens in arguments.
func schedule(origin string) error {
	if !validOrigin(origin) {
		return badConfig
	}
	l, err := installation()
	if err != nil {
		return err
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	dir, err := staging(l.root)
	if err != nil {
		return err
	}
	target := filepath.Join(dir, "Panoptic-Enroll.exe")
	if privateWrite(target, b) != nil {
		return errors.New("unable to stage protected helper")
	}
	action := `"` + target + `" -sync -origin ` + origin
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(sys, "schtasks.exe"), "/Create", "/TN", "Panoptic Sensor Check-in", "/SC", "MINUTE", "/MO", "5", "/RU", "SYSTEM", "/TR", action)
	cmd.Dir = dir
	if cmd.Run() != nil {
		return errors.New("could not register Panoptic Sensor Check-in; inspect Task Scheduler for an existing task")
	}
	fmt.Println("Registered Panoptic Sensor Check-in every five minutes. Manage or remove it in Task Scheduler.")
	return nil
}

func adopt(origin, host string) error {
	l, err := installation()
	if err != nil {
		return err
	}
	s, err := l.inspect()
	if err != nil || s == nil {
		return errors.New("adoption requires a running stock installation")
	}
	defer s.Close()
	raw, err := os.ReadFile(l.config)
	if err != nil {
		return badConfig
	}
	root, password, err := adoption(raw, origin)
	if err != nil {
		return err
	}
	inv, err := inspectRules(l.root, root)
	if err != nil {
		return errors.New("verify stock files, local rules and paths before adoption")
	}
	d := device{origin, host, password}
	if _, err = d.checkin("running", inv.observed, "", false); err != nil {
		return err
	}
	dir, err := staging(l.root)
	if err != nil {
		return err
	}
	_, err = stageConfig(l, s, dir, raw, nil, func(string) ([]byte, error) { return yaml.Marshal(root) })
	return err
}

func ensureSensor() error {
	l, err := installation()
	if err != nil {
		return err
	}
	s, err := l.inspect()
	if err != nil {
		return err
	}
	if s != nil {
		return s.Close()
	}
	fmt.Println("Downloading and verifying the signed Fibratus 3.1.1 installer...")
	if err = installMSI(filepath.Dir(l.root)); err != nil {
		return err
	}
	s, err = l.inspect()
	if err != nil || s == nil {
		return errors.New("could not confirm installed Fibratus service and version")
	}
	s.Close()
	return preflight()
}
