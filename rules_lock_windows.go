package main

import (
	"errors"
	"syscall"
)

const errSharingViolation = syscall.Errno(32)

// The file is open for one process only.
func tryLock(path string) (unlock func(), busy bool) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return func() {}, false
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return func() {}, errors.Is(err, errSharingViolation)
	}
	return func() { syscall.CloseHandle(h) }, false
}
