//go:build windows

package main

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type shellExecuteInfo struct {
	size       uint32
	mask       uint32
	window     windows.HWND
	verb       *uint16
	file       *uint16
	parameters *uint16
	directory  *uint16
	show       int32
	instance   windows.Handle
	idList     uintptr
	class      *uint16
	classKey   windows.Handle
	hotKey     uint32
	icon       windows.Handle
	process    windows.Handle
}

var shellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

// runElevated: окно UAC, ядро запускается скрыто. Вывод ядра не перехватить — текст ошибки окно берёт из status.json.
func runElevated(bin string, args ...string) (string, error) {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = windows.EscapeArg(a)
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(bin)
	if err != nil {
		return "", err
	}
	line, err := windows.UTF16PtrFromString(strings.Join(q, " "))
	if err != nil {
		return "", err
	}
	const keepProcess, noAsync = 0x40, 0x100
	info := &shellExecuteInfo{mask: keepProcess | noAsync, verb: verb, file: file, parameters: line}
	info.size = uint32(unsafe.Sizeof(*info))
	if ok, _, err := shellExecuteEx.Call(uintptr(unsafe.Pointer(info))); ok == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return "CANCELLED", err
		}
		return "", err
	}
	if info.process == 0 {
		return "", errors.New("no process")
	}
	defer windows.CloseHandle(info.process)
	if _, err := windows.WaitForSingleObject(info.process, windows.INFINITE); err != nil {
		return "", err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.process, &code); err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("exit status %d", code)
	}
	return "", nil
}

func isCancel(err error, out string) bool { return strings.Contains(out, "CANCELLED") }

func elevationHint(err error, text string) string { return text }

// hideConsole — ядро консольное; без этого при чтении ID устройства или версии мелькало бы чёрное окно.
func hideConsole(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
