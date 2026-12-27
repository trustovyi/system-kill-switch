package main

import "golang.org/x/sys/windows"

// serviceAlive: the service of the core runs. Any user may ask.
func serviceAlive() bool {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(m)
	name, _ := windows.UTF16PtrFromString("SystemKillSwitch")
	s, err := windows.OpenService(m, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(s)
	var st windows.SERVICE_STATUS
	return windows.QueryServiceStatus(s, &st) == nil && st.CurrentState == windows.SERVICE_RUNNING
}
