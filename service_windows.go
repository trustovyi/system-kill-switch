package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/trustovyi/system-kill-switch/internal/boot"
	"github.com/trustovyi/system-kill-switch/internal/update"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func goos() string { return "windows" }

// The installer creates this service, once. The program only talks to it: it never creates or changes it.
const serviceName = "SystemKillSwitch"

// inService: this process is the service and holds the rules.
var inService bool

var errNoService = errors.New("служба System Kill Switch не работает. Запустите установщик ещё раз")

const askService = svc.Cmd(200) // a request is waiting in the folder

// request is a person's decision passed to the service. The folder is closed to everybody but administrators.
type request struct {
	ID          string `json:"id"`
	Action      string `json:"action"`
	Config      Config `json:"config"`
	ActiveSince int64  `json:"active_since,omitempty"`
	Message     string `json:"message,omitempty"`
}

type answer struct {
	ID    string `json:"id"`
	Error string `json:"error,omitempty"`
}

// offMark in the folder of requests: a person asked for the internet back while the service was stopped.
// «Вернуть интернет» writes it too, see installer/internet-back.cmd.
const offMark = "off"

// clientError: a command failed before it reached the service, the window has to see why.
var clientError string

func requestDir() string { return filepath.Join(configDir(), "service") }

// privateDir: administrators and the system only. A folder made by somebody else is thrown away.
func privateDir(path string) error {
	return dirWithRights(path, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

func dirWithRights(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	for range 2 {
		sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(24)
		err = windows.CreateDirectory(name, sa)
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return err
		}
		if ownedBySystem(path) {
			// Older versions made it with the rights of the parent, where any user may add files.
			dacl, _, err := sd.DACL()
			if err != nil {
				return err
			}
			return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
		}
		if err := os.RemoveAll(path); err != nil {
			return err
		}
	}
	return err
}

func ownedBySystem(path string) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	return err == nil && (owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.IsWellKnown(windows.WinLocalSystemSid))
}

func openService(access uint32) (windows.Handle, func(), error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, nil, err
	}
	name, _ := windows.UTF16PtrFromString(serviceName)
	s, err := windows.OpenService(m, name, access)
	if err != nil {
		windows.CloseServiceHandle(m)
		return 0, nil, err
	}
	return s, func() { windows.CloseServiceHandle(s); windows.CloseServiceHandle(m) }, nil
}

func serviceRunning() bool {
	s, done, err := openService(windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	defer done()
	var st windows.SERVICE_STATUS
	return windows.QueryServiceStatus(s, &st) == nil && st.CurrentState == windows.SERVICE_RUNNING
}

// viaService: a command of a person is done by the service. The answer comes back in a file.
func viaService(action string, cfg Config) (bool, error) {
	if inService {
		return false, nil
	}
	s, done, err := openService(windows.SERVICE_QUERY_STATUS | windows.SERVICE_START | windows.SERVICE_USER_DEFINED_CONTROL)
	if err != nil {
		return true, errNoService
	}
	defer done()
	if err := privateDir(requestDir()); err != nil {
		return true, err
	}
	var st windows.SERVICE_STATUS
	for i := 0; ; i++ {
		if err := windows.QueryServiceStatus(s, &st); err != nil {
			return true, errNoService
		}
		if st.CurrentState == windows.SERVICE_RUNNING {
			break
		}
		if action == "off" && st.CurrentState == windows.SERVICE_STOPPED {
			_ = writePublic(requestDir(), offMark, nil) // it starts without the rules
		}
		if i == 0 || st.CurrentState == windows.SERVICE_STOPPED && i%20 == 0 {
			_ = windows.StartService(s, 0, nil)
		}
		if i > 200 {
			return true, errNoService
		}
		time.Sleep(100 * time.Millisecond)
	}
	r := request{ID: strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36), Action: action, Config: cfg, ActiveSince: appliedAt, Message: clientError}
	data, _ := json.Marshal(r)
	if err := writePublic(requestDir(), "request-"+r.ID+".json", data); err != nil {
		return true, err
	}
	reply := filepath.Join(requestDir(), "answer-"+r.ID+".json")
	defer os.Remove(reply)
	if err := windows.ControlService(s, uint32(askService), &st); err != nil {
		return true, errNoService
	}
	for end := time.Now().Add(2 * time.Minute); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		var a answer
		if b, err := os.ReadFile(reply); err != nil || json.Unmarshal(b, &a) != nil || a.ID != r.ID {
			continue
		}
		if a.Error != "" {
			return true, errors.New(a.Error)
		}
		return true, nil
	}
	return true, errors.New("служба System Kill Switch не ответила")
}

var requests sync.Mutex

func serveRequests() {
	requests.Lock()
	defer requests.Unlock()
	if !ownedBySystem(requestDir()) {
		return
	}
	files, _ := filepath.Glob(filepath.Join(requestDir(), "request-*.json"))
	for _, f := range files {
		data, err := os.ReadFile(f)
		_ = os.Remove(f)
		var r request
		if err != nil || json.Unmarshal(data, &r) != nil || r.ID == "" || strings.ContainsAny(r.ID, `\/:.`) {
			continue
		}
		var a answer
		a.ID = r.ID
		if err := serve(r); err != nil {
			a.Error = err.Error()
		}
		// The window reads the status right after the command ends, so it comes first.
		if r.Message != "" {
			writeStatus(r.Message)
		} else {
			writeStatus(a.Error)
		}
		data, _ = json.Marshal(a)
		_ = writePublic(requestDir(), "answer-"+r.ID+".json", data)
	}
}

func serve(r request) error {
	switch r.Action {
	case "on":
		if r.ActiveSince > 0 {
			appliedAt = r.ActiveSince
		}
		return turnOn(r.Config)
	case "off":
		return turnOff()
	case "refresh":
		return refresh()
	case "status":
		return nil
	}
	return otherRequest(r)
}

type keeper struct{}

// Execute holds the rules while the process lives. Stopping the service, in any way, gives the internet back.
func (keeper) Execute(_ []string, changes <-chan svc.ChangeRequest, state chan<- svc.Status) (bool, uint32) {
	state <- svc.Status{State: svc.StartPending}
	inService = true
	dir := configDir()
	_ = ensureStatusDir(dir)
	_ = privateDir(requestDir())
	_ = os.Remove(filepath.Join(dir, "refresh.try"))
	leftovers()
	startErr := restoreOnStart()
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	state <- svc.Status{State: svc.Running, Accepts: accepts}
	quit := make(chan struct{})
	go func() {
		message := ""
		if startErr != nil {
			message = startErr.Error()
		}
		writeStatus(message)
		finishUpdate(dir)
		serveRequests()
		minute := time.NewTicker(time.Minute)
		defer minute.Stop()
		for {
			_ = scheduled()
			select {
			case <-quit:
				return
			case <-minute.C:
			}
		}
	}()
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				unlock := lockRules()
				_ = followAdapters()
				unlock()
			}
		}
	}()
	for c := range changes {
		switch c.Cmd {
		case svc.Interrogate:
			state <- c.CurrentStatus
		case askService:
			go serveRequests()
		case svc.Stop, svc.Shutdown:
			state <- svc.Status{State: svc.StopPending}
			close(quit)
			rules.Lock()
			if rules.session != nil {
				rules.session.close()
				rules.session = nil
			}
			// Kept locked: nothing puts the rules back while the process ends.
			return false, 0
		}
	}
	return false, 0
}

// restoreOnStart puts the saved rules back before the service reports that it runs. Only then the rules
// of an older version leave Windows Firewall, so an update from it leaves no gap.
func restoreOnStart() error {
	defer lockRules()()
	cfg := loadConfig()
	if ownedBySystem(requestDir()) && os.Remove(filepath.Join(requestDir(), offMark)) == nil && cfg.Enabled {
		cfg.Enabled = false
		if err := saveConfig(cfg); err != nil {
			return err
		}
		logEvent(configDir(), "защита выключена командой человека")
	}
	if !cfg.Enabled {
		return dropOldRules(winGroup)
	}
	appliedAt = legacyActiveSince(configDir(), boot.Start()) // the same protection goes on
	if err := restoreSaved(cfg); err != nil {
		p, e := cfg.plan()
		if e != nil {
			return e
		}
		if e = applyProtection(p); e != nil {
			return e
		}
	}
	logEvent(configDir(), "служба запущена, правила на месте")
	return dropOldRules(winGroup)
}

// bridge holds the saved rules while the installer replaces the service: the old one stops, the new one starts,
// and the protection has no gap. It writes the file when the rules are in place and leaves when the service runs.
func bridge(ready string) error {
	inService = true
	cfg := loadConfig()
	if cfg.Enabled && serviceRunning() {
		if err := restoreSaved(cfg); err != nil {
			return err
		}
	}
	if err := os.WriteFile(ready, nil, 0o600); err != nil || !cfg.Enabled {
		return err
	}
	stopped := false
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		running := serviceRunning()
		stopped = stopped || !running
		if stopped && running {
			break
		}
	}
	return nil
}

func runService() error {
	is, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !is {
		return errors.New("эту команду запускает только Windows")
	}
	return svc.Run(serviceName, keeper{})
}

// ---------- update ----------

func stagingRoot() string {
	dir := filepath.Join(configDir(), "update")
	_ = privateDir(dir)
	return dir
}

func prepareControls(path string) error {
	return dirWithRights(path, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)")
}

func ensureBundleShortcut() {}

// leftovers of the last update: files that were running while the installer replaced them, and an unfinished download.
func leftovers() {
	for _, pattern := range []string{filepath.Join(programDir(), "*.old"), filepath.Join(requestDir(), "answer-*.json"), filepath.Join(stagingRoot(), "*"), filepath.Join(stagingRoot(), ".sks-*")} {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			_ = os.RemoveAll(f)
		}
	}
}

// installPackage runs the signed installer. It stops this service, replaces the files and starts the service again.
// The service itself stays as it is.
func installPackage(file, v string, commit func() error) error {
	setup := filepath.Join(stagingRoot(), "System-Kill-Switch-Setup.exe")
	_ = os.Remove(setup)
	if err := os.Rename(file, setup); err != nil {
		return err
	}
	if err := commit(); err != nil {
		return err
	}
	if err := writePublic(requestDir(), "updating", []byte(v)); err != nil {
		return err
	}
	cmd := exec.Command(setup, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/UPDATE")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	if err := cmd.Run(); err != nil {
		_ = os.Remove(filepath.Join(requestDir(), "updating"))
		return err
	}
	// Reached only when the installer left this process running.
	return update.Invalid
}

// finishUpdate: the first start after an update tells the window that the new version is in place.
func finishUpdate(dir string) {
	marker := filepath.Join(requestDir(), "updating")
	want, err := os.ReadFile(marker)
	if err != nil {
		return
	}
	_ = os.Remove(marker)
	state := update.State{Checked: time.Now().Unix()}
	if strings.TrimSpace(string(want)) == version {
		state.Installed = version
	} else {
		state.Failed = true
	}
	data, _ := json.Marshal(state)
	_ = writePublic(dir, "update.json", data)
	logEvent(dir, "обновление закончено")
}

// ---------- what other systems do in their schedulers ----------

func programDir() string {
	base, _ := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if !filepath.IsAbs(base) {
		return ""
	}
	return filepath.Join(base, "System Kill Switch")
}

func installedBundle() bool {
	exe, err := os.Executable()
	return err == nil && isInWinProgramDir(exe, programDir())
}

func canMigrateBundle() bool { return false }

// The service is there since the installation and starts with Windows. Nothing to create.
func installScheduler() error   { return nil }
func uninstallScheduler() error { return nil }

func schedulerInstalled() bool {
	s, done, err := openService(windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return false
	}
	defer done()
	size := uint32(8 << 10)
	buf := make([]uint64, size/8)
	c := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	return windows.QueryServiceConfig(s, c, size, &size) == nil && c.StartType == windows.SERVICE_AUTO_START
}
