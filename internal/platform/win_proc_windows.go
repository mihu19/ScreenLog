//go:build windows

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	createNoWindow        = 0x08000000
	detachedProcess       = 0x00000008
	createNewProcessGroup = 0x00000200
)

// IsProcessAlive checks whether a Windows PID is currently active.
func IsProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	const stillActive = 259
	return code == stillActive
}

// SpawnHiddenDetached launches an executable in the background with no console window.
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

// IsElevated reports whether the current process has Administrator / SYSTEM privileges.
func IsElevated() bool {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)

	token := windows.Token(0)
	member, err := token.IsMember(sid)
	if err == nil && member {
		return true
	}
	// Also check if running as LocalSystem (SYSTEM).
	var sysSID *windows.SID
	err = windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		1,
		windows.SECURITY_LOCAL_SYSTEM_RID,
		0, 0, 0, 0, 0, 0, 0,
		&sysSID,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sysSID)
	sysMember, err := token.IsMember(sysSID)
	return err == nil && sysMember
}

// LockDataDirACLs restricts a directory to SYSTEM and Administrators only using icacls
// (requires elevation; returns a descriptive error if run as standard user).
func LockDataDirACLs(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if !IsElevated() {
		return fmt.Errorf("elevation required to harden NTFS ACLs on %s", dir)
	}
	cmd := exec.Command("icacls", dir, "/inheritance:r", "/grant:r", "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls failed: %w (%s)", err, string(out))
	}
	return nil
}

// HardenCurrentProcessDACL modifies the current process DACL to deny PROCESS_TERMINATE
// to non-admin users when running with sufficient rights. Best-effort; returns error if not permitted.
func HardenCurrentProcessDACL() error {
	// SDDL: D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x1000;;;AU)
	// SYSTEM: Generic All, Builtin Admins: Generic All, Authenticated Users: PROCESS_QUERY_LIMITED_INFORMATION only (no TERMINATE).
	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x1000;;;AU)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	hProc := windows.CurrentProcess()
	return windows.SetSecurityInfo(
		hProc,
		windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
}

var (
	advapi32                    = windows.NewLazySystemDLL("advapi32.dll")
	userenv                     = windows.NewLazySystemDLL("userenv.dll")
	procWTSGetActiveConsoleSess = kernel32.NewProc("WTSGetActiveConsoleSessionId")
	procWTSQueryUserToken       = wtsapi32.NewProc("WTSQueryUserToken")
	procCreateEnvironmentBlock  = userenv.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock = userenv.NewProc("DestroyEnvironmentBlock")
	procGetConsoleWindow        = kernel32.NewProc("GetConsoleWindow")
	procFreeConsole             = kernel32.NewProc("FreeConsole")
	procShowWindowProc          = user32.NewProc("ShowWindow")
)

// HideOwnConsoleWindow hides and detaches any console window attached to a background worker process.
func HideOwnConsoleWindow() {
	if hwnd, _, _ := procGetConsoleWindow.Call(); hwnd != 0 {
		procShowWindowProc.Call(hwnd, 0) // SW_HIDE
	}
	procFreeConsole.Call()
}

// LaunchInActiveUserSession launches exe+args inside the active interactive Windows user session
// when called from a Session 0 LocalSystem service (using WTSQueryUserToken + CreateProcessAsUser).
func LaunchInActiveUserSession(exe string, cmdLine string) (int, error) {
	sessID, _, _ := procWTSGetActiveConsoleSess.Call()
	if uint32(sessID) == 0xFFFFFFFF {
		return 0, fmt.Errorf("no active interactive console session")
	}

	var userToken windows.Token
	r, _, err := procWTSQueryUserToken.Call(sessID, uintptr(unsafe.Pointer(&userToken)))
	if r == 0 {
		return 0, fmt.Errorf("WTSQueryUserToken(session=%d): %w", uint32(sessID), err)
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
		return 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer primaryToken.Close()

	var envBlock uintptr
	procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(primaryToken), 0)
	if envBlock != 0 {
		defer procDestroyEnvironmentBlock.Call(envBlock)
	}

	appName, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return 0, err
	}
	cmdPtr, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		return 0, err
	}
	desktopPtr, _ := windows.UTF16PtrFromString(`winsta0\default`)

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = desktopPtr
	si.Flags = windows.STARTF_USESHOWWINDOW
	si.ShowWindow = windows.SW_HIDE

	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT | createNoWindow)
	err = windows.CreateProcessAsUser(
		primaryToken,
		appName,
		cmdPtr,
		nil,
		nil,
		false,
		flags,
		(*uint16)(unsafe.Pointer(envBlock)),
		nil,
		&si,
		&pi,
	)
	if err != nil {
		return 0, fmt.Errorf("CreateProcessAsUser: %w", err)
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return int(pi.ProcessId), nil
}

// AcquireSingleInstanceMutex acquires a named Windows mutex so only one session agent
// runs per interactive user desktop. Returns (releaseFn, true) if acquired, or (nil, false) if already held.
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
	return func() {
		_ = windows.CloseHandle(h)
	}, true
}
