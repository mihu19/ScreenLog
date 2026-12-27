//go:build windows

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32                  = windows.NewLazySystemDLL("shell32.dll")
	procSHGetKnownFolderPath = shell32.NewProc("SHGetKnownFolderPath")
	procCoTaskMemFree        = ole32.NewProc("CoTaskMemFree")

	// FOLDERID_Desktop {B4BFCC3A-DB2C-424C-B029-7FE99A87C641}
	folderIDDesktop = windows.GUID{
		Data1: 0xB4BFCC3A, Data2: 0xDB2C, Data3: 0x424C,
		Data4: [8]byte{0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41},
	}
	// FOLDERID_PublicDesktop {C4AA340D-F20F-4863-AFEF-F87EF2E6BA25}
	folderIDPublicDesktop = windows.GUID{
		Data1: 0xC4AA340D, Data2: 0xF20F, Data3: 0x4863,
		Data4: [8]byte{0xAF, 0xEF, 0xF8, 0x7E, 0xF2, 0xE6, 0xBA, 0x25},
	}

	// CLSID_ShellLink {00021401-0000-0000-C000-000000000046}
	clsidShellLink = windows.GUID{
		Data1: 0x00021401, Data2: 0x0000, Data3: 0x0000,
		Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46},
	}
	// IID_IShellLinkW {000214F9-0000-0000-C000-000000000046}
	iidIShellLinkW = windows.GUID{
		Data1: 0x000214F9, Data2: 0x0000, Data3: 0x0000,
		Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46},
	}
	// IID_IPersistFile {0000010b-0000-0000-C000-000000000046}
	iidIPersistFile = windows.GUID{
		Data1: 0x0000010B, Data2: 0x0000, Data3: 0x0000,
		Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46},
	}
)

const (
	coinitApartmentThreaded = 0x2
	swShowNormal            = 1
	desktopShortcutName     = "ScreenLog.lnk"
)

func getKnownFolderPath(id *windows.GUID) string {
	var pPath uintptr
	hr, _, _ := procSHGetKnownFolderPath.Call(
		uintptr(unsafe.Pointer(id)),
		0,
		0,
		uintptr(unsafe.Pointer(&pPath)),
	)
	if hr != 0 || pPath == 0 {
		return ""
	}
	defer procCoTaskMemFree.Call(pPath)
	return windows.UTF16PtrToString((*uint16)(unsafe.Pointer(pPath)))
}

// DesktopShortcutPath returns the protected Desktop shortcut path:
// Public Desktop in Service Mode (visible to all users, unremovable by standard users),
// or the current user's Desktop in Portable Mode.
func DesktopShortcutPath(serviceMode bool) string {
	if serviceMode {
		if p := getKnownFolderPath(&folderIDPublicDesktop); p != "" {
			return filepath.Join(p, desktopShortcutName)
		}
		if pub := os.Getenv("PUBLIC"); pub != "" {
			return filepath.Join(pub, "Desktop", desktopShortcutName)
		}
		return filepath.Join(`C:\Users\Public\Desktop`, desktopShortcutName)
	}
	if p := getKnownFolderPath(&folderIDDesktop); p != "" {
		return filepath.Join(p, desktopShortcutName)
	}
	if home := os.Getenv("USERPROFILE"); home != "" {
		return filepath.Join(home, "Desktop", desktopShortcutName)
	}
	return desktopShortcutName
}

// CreateWindowsShortcut writes a Windows .lnk shortcut using pure-Go COM (IShellLinkW + IPersistFile).
func CreateWindowsShortcut(shortcutPath, targetPath, args, workDir, description, iconPath string, iconIndex int) error {
	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
		needUninit := hr == 0 || hr == 1
		if needUninit {
			defer procCoUninitialize.Call()
		}

		var shellLink uintptr
		hr, _, _ = procCoCreateInstance.Call(
			uintptr(unsafe.Pointer(&clsidShellLink)),
			0,
			clsctxInprocServer,
			uintptr(unsafe.Pointer(&iidIShellLinkW)),
			uintptr(unsafe.Pointer(&shellLink)),
		)
		if hr != 0 || shellLink == 0 {
			errCh <- fmt.Errorf("CoCreateInstance(ShellLink) failed: 0x%x", hr)
			return
		}
		defer comRelease(shellLink)

		targetPtr, err := windows.UTF16PtrFromString(targetPath)
		if err != nil {
			errCh <- err
			return
		}
		// IShellLinkW::SetPath (vtable index 20)
		hr, _, _ = syscall.SyscallN(comMethod(shellLink, 20), shellLink, uintptr(unsafe.Pointer(targetPtr)))
		if hr != 0 {
			errCh <- fmt.Errorf("IShellLinkW::SetPath failed: 0x%x", hr)
			return
		}

		if args != "" {
			argsPtr, _ := windows.UTF16PtrFromString(args)
			// IShellLinkW::SetArguments (vtable index 11)
			syscall.SyscallN(comMethod(shellLink, 11), shellLink, uintptr(unsafe.Pointer(argsPtr)))
		}
		if workDir != "" {
			wdPtr, _ := windows.UTF16PtrFromString(workDir)
			// IShellLinkW::SetWorkingDirectory (vtable index 9)
			syscall.SyscallN(comMethod(shellLink, 9), shellLink, uintptr(unsafe.Pointer(wdPtr)))
		}
		if description != "" {
			descPtr, _ := windows.UTF16PtrFromString(description)
			// IShellLinkW::SetDescription (vtable index 7)
			syscall.SyscallN(comMethod(shellLink, 7), shellLink, uintptr(unsafe.Pointer(descPtr)))
		}
		if iconPath != "" {
			iconPtr, _ := windows.UTF16PtrFromString(iconPath)
			// IShellLinkW::SetIconLocation (vtable index 17)
			syscall.SyscallN(comMethod(shellLink, 17), shellLink, uintptr(unsafe.Pointer(iconPtr)), uintptr(iconIndex))
		}
		// IShellLinkW::SetShowCmd (vtable index 15)
		syscall.SyscallN(comMethod(shellLink, 15), shellLink, swShowNormal)

		var persistFile uintptr
		// IUnknown::QueryInterface (vtable index 0)
		hr, _, _ = syscall.SyscallN(
			comMethod(shellLink, 0),
			shellLink,
			uintptr(unsafe.Pointer(&iidIPersistFile)),
			uintptr(unsafe.Pointer(&persistFile)),
		)
		if hr != 0 || persistFile == 0 {
			errCh <- fmt.Errorf("QueryInterface(IPersistFile) failed: 0x%x", hr)
			return
		}
		defer comRelease(persistFile)

		lnkPtr, err := windows.UTF16PtrFromString(shortcutPath)
		if err != nil {
			errCh <- err
			return
		}
		// IPersistFile::Save (vtable index 6)
		hr, _, _ = syscall.SyscallN(comMethod(persistFile, 6), persistFile, uintptr(unsafe.Pointer(lnkPtr)), 1)
		if hr != 0 {
			errCh <- fmt.Errorf("IPersistFile::Save failed: 0x%x", hr)
			return
		}

		errCh <- nil
	}()
	return <-errCh
}

func runHiddenIcacls(args ...string) error {
	cmd := exec.Command("icacls", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls %v: %w (%s)", args, err, string(out))
	}
	return nil
}

func currentUserAccount() string {
	user := os.Getenv("USERNAME")
	domain := os.Getenv("USERDOMAIN")
	if domain != "" && user != "" {
		return domain + `\` + user
	}
	return user
}

// LockShortcutFile hardens a Desktop .lnk file with ReadOnly and allow-only (RX) NTFS ACLs
// (without explicit DENY ACEs, which break Windows ShellExecute .lnk launching) so standard
// deletion/modification is blocked while double-clicking opens the shortcut cleanly.
func LockShortcutFile(shortcutPath string, serviceMode bool) error {
	p, err := windows.UTF16PtrFromString(shortcutPath)
	if err != nil {
		return err
	}
	_ = windows.SetFileAttributes(p, windows.FILE_ATTRIBUTE_READONLY)

	if serviceMode && IsElevated() {
		return runHiddenIcacls(
			shortcutPath,
			"/inheritance:r",
			"/grant:r", "SYSTEM:(F)",
			"/grant:r", "Administrators:(F)",
			"/grant:r", "Users:(RX)",
		)
	}
	if acct := currentUserAccount(); acct != "" {
		return runHiddenIcacls(
			shortcutPath,
			"/inheritance:r",
			"/grant:r", "SYSTEM:(F)",
			"/grant:r", "Administrators:(F)",
			"/grant:r", fmt.Sprintf("%s:(RX)", acct),
		)
	}
	return nil
}

// UnlockShortcutFile removes the Deny-Delete ACLs and ReadOnly flag prior to authorized uninstall.
func UnlockShortcutFile(shortcutPath string) error {
	_ = runHiddenIcacls(shortcutPath, "/remove:d", "Users")
	if acct := currentUserAccount(); acct != "" {
		_ = runHiddenIcacls(shortcutPath, "/remove:d", acct)
	}
	_ = runHiddenIcacls(shortcutPath, "/reset")
	if p, err := windows.UTF16PtrFromString(shortcutPath); err == nil {
		_ = windows.SetFileAttributes(p, windows.FILE_ATTRIBUTE_NORMAL)
	}
	return nil
}

func defaultShortcutIconPath() string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "timedate.cpl")
}

// EnsureProtectedDesktopShortcut guarantees that shortcutPath exists, points to targetPath,
// and has non-removable NTFS ACLs applied. Returns restored=true if it had to recreate the shortcut.
func EnsureProtectedDesktopShortcut(shortcutPath, targetPath, args, description string, serviceMode bool) (bool, error) {
	if shortcutPath == "" || targetPath == "" {
		return false, nil
	}

	fi, err := os.Stat(shortcutPath)
	if err == nil && fi.Size() > 0 {
		// Verify ReadOnly attribute is still intact; re-lock if tampered with.
		if p, pErr := windows.UTF16PtrFromString(shortcutPath); pErr == nil {
			if attrs, aErr := windows.GetFileAttributes(p); aErr == nil && (attrs&windows.FILE_ATTRIBUTE_READONLY) == 0 {
				_ = LockShortcutFile(shortcutPath, serviceMode)
			}
		}
		return false, nil
	}

	if err := os.MkdirAll(filepath.Dir(shortcutPath), 0o755); err != nil {
		return false, err
	}
	_ = UnlockShortcutFile(shortcutPath)

	if err := CreateWindowsShortcut(
		shortcutPath,
		targetPath,
		args,
		filepath.Dir(targetPath),
		description,
		defaultShortcutIconPath(),
		0,
	); err != nil {
		return false, err
	}

	_ = LockShortcutFile(shortcutPath, serviceMode)
	return true, nil
}

// RemoveProtectedDesktopShortcut unlocks and removes the Desktop shortcut during authorized uninstall.
func RemoveProtectedDesktopShortcut(shortcutPath string) error {
	if shortcutPath == "" {
		return nil
	}
	if _, err := os.Stat(shortcutPath); os.IsNotExist(err) {
		return nil
	}
	_ = UnlockShortcutFile(shortcutPath)
	return os.Remove(shortcutPath)
}
