//go:build windows

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The rules exist only inside the service, see wfp_windows.go. A command started by a person asks the service.
var rules struct {
	sync.Mutex
	session *wfp
	plan    Plan
	seen    adapters
}

func backendOn(p Plan) error {
	if !inService {
		return errNoService
	}
	rules.Lock()
	defer rules.Unlock()
	return applyRules(p, readAdapters())
}

func applyRules(p Plan, seen adapters) error {
	allowed := p.allowedPrefixes()
	var err error
	// The filtering service of Windows may have been restarted: the old session is dead then.
	for range 2 {
		if rules.session == nil {
			if rules.session, err = openWFP(); err != nil {
				rules.session = nil
				continue
			}
		}
		if err = rules.session.apply(allowed, seen.closed, seen.open); err == nil {
			rules.plan, rules.seen = p, seen
			return nil
		}
		if rules.session.inPlace() {
			return err // the previous rules still work, keep them
		}
		rules.session.close()
		rules.session = nil
	}
	return err
}

// followAdapters makes the rules again when the set of adapters has changed.
func followAdapters() error {
	rules.Lock()
	defer rules.Unlock()
	if rules.session == nil {
		return nil
	}
	seen := readAdapters()
	if seen.same(rules.seen) {
		rules.seen.vpn = seen.vpn
		return nil
	}
	return applyRules(rules.plan, seen)
}

func backendOff() error {
	rules.Lock()
	if rules.session != nil {
		rules.session.close()
		rules.session = nil
	}
	rules.Unlock()
	return dropOldRules(winGroup)
}

func backendActive() bool {
	if !inService {
		st := serviceStatus()
		return st.Active
	}
	rules.Lock()
	defer rules.Unlock()
	return rules.session.inPlace()
}

// backendRules describes the rules for verifyRules. It answers only after Windows has confirmed each of them.
func backendRules() (string, error) {
	rules.Lock()
	defer rules.Unlock()
	if !rules.session.inPlace() {
		return "", errors.New("правил System Kill Switch в файрволе нет")
	}
	seen := readAdapters()
	tunnelMoved, closedVPN = !seen.same(rules.seen), seen.vpn
	return GenWin(rules.plan) + "#wired 1\n#wireless 1\n", nil
}

// Versions up to 1.0.5 kept the rules in Windows Firewall, where they outlive the program.
const winGroup = "SystemKillSwitch"

const oldRulesKey = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`

func oldRules(group string) []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, oldRulesKey, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	ids, _ := k.ReadValueNames(-1)
	var out []string
	for _, id := range ids {
		v, _, err := k.GetStringValue(id)
		if err != nil || !strings.Contains(v, "|EmbedCtxt="+group+"|") {
			continue
		}
		if _, rest, ok := strings.Cut(v, "|Name="); ok {
			name, _, _ := strings.Cut(rest, "|")
			out = append(out, name)
		}
	}
	return out
}

func dropOldRules(group string) error {
	done := map[string]bool{}
	for _, name := range oldRules(group) {
		if !done[name] {
			done[name] = true
			_ = exec.Command(systemTool("netsh.exe"), "advfirewall", "firewall", "delete", "rule", "name="+name, "dir=out").Run()
		}
	}
	if len(done) > 0 && len(oldRules(group)) > 0 {
		return errors.New("правила прежней версии не удалились из брандмауэра Windows")
	}
	return nil
}

func systemTool(name string) string {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return name
	}
	return filepath.Join(dir, name)
}

// currentChecks: only the service can read its rules, a command shows its last answer.
func currentChecks(cfg Config) []Check {
	if !inService {
		return serviceStatus().Checks
	}
	return verifyRules(parsePrefixes(cfg.Applied), mustDirect(cfg.Direct))
}

func isAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

func elevate(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = windows.EscapeArg(a)
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	line, err := windows.UTF16PtrFromString(strings.Join(q, " "))
	if err != nil {
		return err
	}
	if err := windows.ShellExecute(0, verb, file, line, nil, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("не удалось получить права администратора: %v", err)
	}
	os.Exit(0)
	return nil
}

// pause не даёт окну закрыться сразу после команды при запуске двойным кликом.
func pause() {
	fmt.Print("\nНажмите Enter, чтобы закрыть окно...")
	bufio.NewReader(os.Stdin).ReadString('\n')
}

// serviceStatus is what a command sees: the last answer of a service that is running now.
func serviceStatus() Status {
	var st Status
	if !serviceRunning() {
		return st
	}
	data, err := os.ReadFile(filepath.Join(configDir(), "status.json"))
	if err != nil || json.Unmarshal(data, &st) != nil || time.Since(time.Unix(st.CheckedAt, 0)) > 5*time.Minute {
		return Status{}
	}
	return st
}
