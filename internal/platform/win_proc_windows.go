//go:build windows

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	createNoWindow        = 0x08000000
	createNewProcessGroup = 0x00000200
	createSuspended       = 0x00000004
)

var (
	userenv                     = windows.NewLazySystemDLL("userenv.dll")
	procWTSGetActiveConsoleSess = kernel32.NewProc("WTSGetActiveConsoleSessionId")
	procWTSQueryUserToken       = wtsapi32.NewProc("WTSQueryUserToken")
	procCreateEnvironmentBlock  = userenv.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock = userenv.NewProc("DestroyEnvironmentBlock")
	procGetConsoleWindow        = kernel32.NewProc("GetConsoleWindow")
	procFreeConsole             = kernel32.NewProc("FreeConsole")
	procShowWindowProc          = user32.NewProc("ShowWindow")
)

func systemToolPath(name string) string {
	if sysDir, err := windows.GetSystemDirectory(); err == nil && sysDir != "" {
		return filepath.Join(sysDir, name)
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", name)
}

func IsReparsePoint(path string) bool {
	if path == "" {
		return false
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(p)
	return err == nil && (attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

func HasReparsePoint(path string) bool {
	if path == "" {
		return false
	}
	cur, err := filepath.Abs(path)
	if err != nil {
		cur = filepath.Clean(path)
	}
	for {
		if IsReparsePoint(cur) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur || len(parent) <= 3 {
			return false
		}
		cur = parent
	}
}

func CurrentUserSID() string {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return ""
	}
	return "*" + tu.User.Sid.String()
}

func IsProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		h, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
		if err != nil {
			return false
		}
		defer windows.CloseHandle(h)
		var code uint32
		const stillActive = 259
		return windows.GetExitCodeProcess(h, &code) == nil && code == stillActive
	}
	defer windows.CloseHandle(h)

	ev, err := windows.WaitForSingleObject(h, 0)
	return err == nil && ev == uint32(windows.WAIT_TIMEOUT)
}

type ManagedProcess struct {
	PID    int
	handle windows.Handle
}

func (p *ManagedProcess) Alive() bool {
	if p == nil || p.handle == 0 {
		return false
	}
	ev, err := windows.WaitForSingleObject(p.handle, 0)
	return err == nil && ev == uint32(windows.WAIT_TIMEOUT)
}

func (p *ManagedProcess) Terminate() error {
	if p == nil || p.handle == 0 {
		return nil
	}
	return windows.TerminateProcess(p.handle, 1)
}

func (p *ManagedProcess) Close() {
	if p == nil || p.handle == 0 {
		return
	}
	_ = windows.CloseHandle(p.handle)
	p.handle = 0
}

func SpawnHiddenDetached(exe string, args ...string) (int, error) {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow | createNewProcessGroup,
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}

func isTokenMemberOfSID(subAuthCount uint8, subAuth0, subAuth1 uint32) bool {
	var sid *windows.SID
	if err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		subAuthCount,
		subAuth0, subAuth1, 0, 0, 0, 0, 0, 0,
		&sid,
	); err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	member, err := windows.Token(0).IsMember(sid)
	return err == nil && member
}

func IsElevated() bool {
	return isTokenMemberOfSID(2, windows.SECURITY_BUILTIN_DOMAIN_RID, windows.DOMAIN_ALIAS_RID_ADMINS) ||
		isTokenMemberOfSID(1, windows.SECURITY_LOCAL_SYSTEM_RID, 0)
}

func runSystemIcacls(args ...string) error {
	cmd := exec.Command(systemToolPath("icacls.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runSystemTakeown(path string) error {
	cmd := exec.Command(systemToolPath("takeown.exe"), "/F", path, "/A")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("takeown %s: %w (%s)", path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// takeOwnershipTree reclaims Administrators ownership via takeown.exe, which enables
// SeTakeOwnershipPrivilege so recovery works even on files with empty DACLs.
func takeOwnershipTree(dir string) error {
	var targets []string
	if err := filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if IsReparsePoint(p) {
			return fmt.Errorf("refusing to harden directory containing reparse point: %s", p)
		}
		targets = append(targets, p)
		return nil
	}); err != nil {
		return err
	}
	for _, p := range targets {
		if err := runSystemTakeown(p); err != nil {
			return err
		}
	}
	return nil
}

// resetChildACLs re-enables NTFS inheritance from the locked parent directory onto
// existing children without running /inheritance:r + (OI)(CI) + /T on files.
func resetChildACLs(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return nil
	}
	return runSystemIcacls(filepath.Join(dir, "*"), "/L", "/reset", "/T", "/C")
}

func VerifyAdminOnlyInstallDir(exePath string) error {
	abs, err := filepath.Abs(exePath)
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	if HasReparsePoint(abs) {
		return fmt.Errorf("refusing to register service from reparse-point path: %s", abs)
	}
	dir := filepath.Dir(abs)
	if !IsElevated() {
		return fmt.Errorf("elevation required to verify install directory %s", dir)
	}

	allowed := false
	cleanAbs := strings.ToLower(filepath.Clean(abs))
	for _, envName := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if root := os.Getenv(envName); root != "" {
			cleanRoot := strings.ToLower(filepath.Clean(root)) + string(os.PathSeparator)
			if strings.HasPrefix(cleanAbs, cleanRoot) {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		return fmt.Errorf("service binary must be installed under Program Files (got %s)", abs)
	}

	if err := takeOwnershipTree(dir); err != nil {
		return err
	}
	if err := runSystemIcacls(
		dir, "/L", "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F",
		"/grant:r", "*S-1-5-32-544:(OI)(CI)F",
		"/grant:r", "*S-1-5-32-545:(OI)(CI)RX",
	); err != nil {
		return err
	}
	return resetChildACLs(dir)
}

func LockDataDirACLs(dir string) error {
	if HasReparsePoint(dir) {
		return fmt.Errorf("refusing to harden reparse-point data directory: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if HasReparsePoint(dir) {
		return fmt.Errorf("data directory became a reparse point: %s", dir)
	}
	if !IsElevated() {
		return fmt.Errorf("elevation required to harden NTFS ACLs on %s", dir)
	}
	if err := takeOwnershipTree(dir); err != nil {
		return err
	}
	if err := runSystemIcacls(
		dir, "/L", "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F",
		"/grant:r", "*S-1-5-32-544:(OI)(CI)F",
	); err != nil {
		return err
	}
	return resetChildACLs(dir)
}

func HardenCurrentProcessDACL() error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x1000;;;AU)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(
		windows.CurrentProcess(),
		windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
}

func hardenKernelObjectAsAdmin(h windows.Handle) error {
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x1000;;;AU)")
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(
		h,
		windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil,
	)
}

func HideOwnConsoleWindow() {
	if hwnd, _, _ := procGetConsoleWindow.Call(); hwnd != 0 {
		procShowWindowProc.Call(hwnd, 0)
	}
	procFreeConsole.Call()
}

func buildEscapedCommandLine(exe string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, syscall.EscapeArg(exe))
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}

func LaunchInActiveUserSession(exe string, args ...string) (*ManagedProcess, error) {
	sessID, _, _ := procWTSGetActiveConsoleSess.Call()
	if uint32(sessID) == 0xFFFFFFFF {
		return nil, fmt.Errorf("no active interactive console session")
	}

	var userToken windows.Token
	r, _, err := procWTSQueryUserToken.Call(sessID, uintptr(unsafe.Pointer(&userToken)))
	if r == 0 {
		return nil, fmt.Errorf("WTSQueryUserToken(session=%d): %w", uint32(sessID), err)
	}
	defer userToken.Close()

	var primaryToken windows.Token
	err = windows.DuplicateTokenEx(
		userToken,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityImpersonation,
		windows.TokenPrimary,
		&primaryToken,
	)
	if err != nil {
		return nil, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer primaryToken.Close()

	var envBlock *uint16
	envOK, _, envErr := procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(primaryToken), 0)
	if envOK == 0 || envBlock == nil {
		return nil, fmt.Errorf("CreateEnvironmentBlock: %w", envErr)
	}
	defer procDestroyEnvironmentBlock.Call(uintptr(unsafe.Pointer(envBlock)))

	appName, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	cmdPtr, err := windows.UTF16PtrFromString(buildEscapedCommandLine(exe, args))
	if err != nil {
		return nil, err
	}
	workDirPtr, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return nil, err
	}
	desktopPtr, _ := windows.UTF16PtrFromString(`winsta0\default`)

	si := windows.StartupInfo{
		Cb:         uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Desktop:    desktopPtr,
		Flags:      windows.STARTF_USESHOWWINDOW,
		ShowWindow: windows.SW_HIDE,
	}

	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT | createNoWindow | createSuspended)
	if err := windows.CreateProcessAsUser(
		primaryToken,
		appName,
		cmdPtr,
		nil,
		nil,
		false,
		flags,
		envBlock,
		workDirPtr,
		&si,
		&pi,
	); err != nil {
		return nil, fmt.Errorf("CreateProcessAsUser: %w", err)
	}

	_ = hardenKernelObjectAsAdmin(pi.Process)
	_ = hardenKernelObjectAsAdmin(pi.Thread)

	if _, rErr := windows.ResumeThread(pi.Thread); rErr != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return nil, fmt.Errorf("ResumeThread: %w", rErr)
	}
	_ = windows.CloseHandle(pi.Thread)
	return &ManagedProcess{
		PID:    int(pi.ProcessId),
		handle: pi.Process,
	}, nil
}

func AcquireSingleInstanceMutex(name string) (func(), bool) {
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, true
	}
	h, err := windows.CreateMutex(nil, false, ptr)
	if err != nil {
		if err == windows.ERROR_ALREADY_EXISTS {
			if h != 0 {
				_ = windows.CloseHandle(h)
			}
			return nil, false
		}
		return nil, true
	}
	return func() { _ = windows.CloseHandle(h) }, true
}
