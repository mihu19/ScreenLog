//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"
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

	folderIDDesktop = windows.GUID{
		Data1: 0xB4BFCC3A, Data2: 0xDB2C, Data3: 0x424C,
		Data4: [8]byte{0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41},
	}
	folderIDPublicDesktop = windows.GUID{
		Data1: 0xC4AA340D, Data2: 0xF20F, Data3: 0x4863,
		Data4: [8]byte{0xAF, 0xEF, 0xF8, 0x7E, 0xF2, 0xE6, 0xBA, 0x25},
	}
	clsidShellLink = windows.GUID{
		Data1: 0x00021401, Data2: 0x0000, Data3: 0x0000,
		Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46},
	}
	iidIShellLinkW = windows.GUID{
		Data1: 0x000214F9, Data2: 0x0000, Data3: 0x0000,
		Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46},
	}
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
	var pPath *uint16
	hr, _, _ := procSHGetKnownFolderPath.Call(
		uintptr(unsafe.Pointer(id)),
		0,
		0,
		uintptr(unsafe.Pointer(&pPath)),
	)
	if int32(hr) < 0 || pPath == nil {
		return ""
	}
	defer procCoTaskMemFree.Call(uintptr(unsafe.Pointer(pPath)))
	return windows.UTF16PtrToString(pPath)
}

func DesktopShortcutPath(serviceMode bool) string {
	if serviceMode {
		if p := getKnownFolderPath(&folderIDPublicDesktop); p != "" {
			return filepath.Join(p, desktopShortcutName)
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

func CreateWindowsShortcut(shortcutPath, targetPath, args, workDir, description, iconPath string, iconIndex int) error {
	if HasReparsePoint(shortcutPath) {
		return fmt.Errorf("refusing to write shortcut through reparse point: %s", shortcutPath)
	}
	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
		if int32(hr) == 0 || int32(hr) == 1 {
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
		if int32(hr) < 0 || shellLink == 0 {
			errCh <- fmt.Errorf("CoCreateInstance(ShellLink) failed: 0x%x", uint32(hr))
			return
		}
		defer comRelease(shellLink)

		targetPtr, err := windows.UTF16PtrFromString(targetPath)
		if err != nil {
			errCh <- err
			return
		}
		// IShellLinkW::SetPath (vtable 20)
		hr, _, _ = syscall.SyscallN(comMethod(shellLink, 20), shellLink, uintptr(unsafe.Pointer(targetPtr)))
		if int32(hr) < 0 {
			errCh <- fmt.Errorf("IShellLinkW::SetPath failed: 0x%x", uint32(hr))
			return
		}

		if args != "" {
			argsPtr, _ := windows.UTF16PtrFromString(args)
			syscall.SyscallN(comMethod(shellLink, 11), shellLink, uintptr(unsafe.Pointer(argsPtr)))
		}
		if workDir != "" {
			wdPtr, _ := windows.UTF16PtrFromString(workDir)
			syscall.SyscallN(comMethod(shellLink, 9), shellLink, uintptr(unsafe.Pointer(wdPtr)))
		}
		if description != "" {
			descPtr, _ := windows.UTF16PtrFromString(description)
			syscall.SyscallN(comMethod(shellLink, 7), shellLink, uintptr(unsafe.Pointer(descPtr)))
		}
		if iconPath != "" {
			iconPtr, _ := windows.UTF16PtrFromString(iconPath)
			syscall.SyscallN(comMethod(shellLink, 17), shellLink, uintptr(unsafe.Pointer(iconPtr)), uintptr(iconIndex))
		}
		syscall.SyscallN(comMethod(shellLink, 15), shellLink, swShowNormal)

		var persistFile uintptr
		hr, _, _ = syscall.SyscallN(
			comMethod(shellLink, 0),
			shellLink,
			uintptr(unsafe.Pointer(&iidIPersistFile)),
			uintptr(unsafe.Pointer(&persistFile)),
		)
		if int32(hr) < 0 || persistFile == 0 {
			errCh <- fmt.Errorf("QueryInterface(IPersistFile) failed: 0x%x", uint32(hr))
			return
		}
		defer comRelease(persistFile)

		lnkPtr, err := windows.UTF16PtrFromString(shortcutPath)
		if err != nil {
			errCh <- err
			return
		}
		// IPersistFile::Save (vtable 6)
		hr, _, _ = syscall.SyscallN(comMethod(persistFile, 6), persistFile, uintptr(unsafe.Pointer(lnkPtr)), 1)
		if int32(hr) < 0 {
			errCh <- fmt.Errorf("IPersistFile::Save failed: 0x%x", uint32(hr))
			return
		}
		errCh <- nil
	}()
	return <-errCh
}

func LockShortcutFile(shortcutPath string, serviceMode bool) error {
	if HasReparsePoint(shortcutPath) {
		return fmt.Errorf("refusing to lock reparse-point shortcut: %s", shortcutPath)
	}
	p, err := windows.UTF16PtrFromString(shortcutPath)
	if err != nil {
		return err
	}
	_ = windows.SetFileAttributes(p, windows.FILE_ATTRIBUTE_READONLY)

	if serviceMode && IsElevated() {
		_ = runSystemIcacls(shortcutPath, "/L", "/setowner", "*S-1-5-32-544")
		return runSystemIcacls(
			shortcutPath, "/L",
			"/inheritance:r",
			"/grant:r", "*S-1-5-18:(F)",
			"/grant:r", "*S-1-5-32-544:(F)",
			"/grant:r", "*S-1-5-32-545:(RX)",
		)
	}
	if sid := CurrentUserSID(); sid != "" {
		return runSystemIcacls(
			shortcutPath, "/L",
			"/inheritance:r",
			"/grant:r", "*S-1-5-18:(F)",
			"/grant:r", "*S-1-5-32-544:(F)",
			"/grant:r", fmt.Sprintf("%s:(RX)", sid),
		)
	}
	return nil
}

func UnlockShortcutFile(shortcutPath string) error {
	if IsReparsePoint(shortcutPath) {
		return fmt.Errorf("refusing to unlock reparse-point shortcut: %s", shortcutPath)
	}
	_ = runSystemIcacls(shortcutPath, "/L", "/remove:d", "*S-1-5-32-545")
	if sid := CurrentUserSID(); sid != "" {
		_ = runSystemIcacls(shortcutPath, "/L", "/remove:d", sid)
	}
	_ = runSystemIcacls(shortcutPath, "/L", "/reset")
	if p, err := windows.UTF16PtrFromString(shortcutPath); err == nil {
		_ = windows.SetFileAttributes(p, windows.FILE_ATTRIBUTE_NORMAL)
	}
	return nil
}

func EnsureProtectedDesktopShortcut(shortcutPath, targetPath, args, description string, serviceMode bool) (bool, error) {
	if shortcutPath == "" || targetPath == "" {
		return false, nil
	}
	if HasReparsePoint(filepath.Dir(shortcutPath)) {
		return false, fmt.Errorf("desktop folder contains reparse point: %s", shortcutPath)
	}
	if IsReparsePoint(shortcutPath) {
		return false, fmt.Errorf("refusing to follow reparse point at %s", shortcutPath)
	}

	fi, err := os.Lstat(shortcutPath)
	if err == nil && fi.Size() > 0 && fi.Mode().IsRegular() {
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
		systemToolPath("timedate.cpl"),
		0,
	); err != nil {
		return false, err
	}

	_ = LockShortcutFile(shortcutPath, serviceMode)
	return true, nil
}

func RemoveProtectedDesktopShortcut(shortcutPath string) error {
	if shortcutPath == "" {
		return nil
	}
	if IsReparsePoint(shortcutPath) {
		return os.Remove(shortcutPath)
	}
	if _, err := os.Lstat(shortcutPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	_ = UnlockShortcutFile(shortcutPath)
	return os.Remove(shortcutPath)
}
