//go:build windows

package main

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func psOutput(script string) (string, error) {
	f, err := os.CreateTemp("", "systemkillswitch-*.ps1")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	// BOM, чтобы Windows PowerShell 5.1 правильно прочитал кириллицу
	f.Write([]byte{0xEF, 0xBB, 0xBF})
	f.WriteString("[Console]::OutputEncoding = [Text.Encoding]::UTF8\n" + script)
	f.Close()
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", f.Name()).CombinedOutput()
	return string(out), err
}

func ps(script string) error {
	out, err := psOutput(script)
	if err != nil {
		return fmt.Errorf("%v\n%s", err, strings.TrimSpace(out))
	}
	return nil
}

func backendOn(p Plan) error {
	if out, err := psOutput(GenWinTap()); err == nil {
		for _, f := range strings.Fields(out) {
			if a, err := netip.ParseAddr(f); err == nil {
				p.TapAddrs = append(p.TapAddrs, a)
			}
		}
	}
	return ps(GenWinOn(p))
}
func backendOff() error   { return ps(GenWinOff()) }
func backendActive() bool { return ps(GenWinActive()) == nil }

func isAdmin() bool {
	return exec.Command("net", "session").Run() == nil
}

func elevate(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.Abs(exe)
	argList := ""
	if len(args) > 0 {
		q := make([]string, len(args))
		for i, a := range args {
			q[i] = "'" + strings.ReplaceAll(a, "'", "''") + "'"
		}
		argList = " -ArgumentList " + strings.Join(q, ",")
	}
	script := fmt.Sprintf("Start-Process -FilePath '%s' -Verb RunAs%s", strings.ReplaceAll(exe, "'", "''"), argList)
	if err := exec.Command("powershell.exe", "-NoProfile", "-Command", script).Run(); err != nil {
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

func backendRules() (string, error) {
	out, err := psOutput(GenWinRules())
	if strings.Contains(out, "FIREWALL_OFF") {
		return "", fmt.Errorf("Брандмауэр Windows выключен — правила не действуют")
	}
	if err != nil {
		return "", fmt.Errorf("правил System Kill Switch в брандмауэре нет")
	}
	tunnelMoved = winTapMoved(out)
	return out, nil
}

// Windows closes open TCP and UDP connections itself when a blocking rule appears, see scripts/test-windows-adapters.ps1.
func cutOldConnections() {}
