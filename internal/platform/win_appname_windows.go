//go:build windows

package platform

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	versionDLL                 = windows.NewLazySystemDLL("version.dll")
	procGetFileVersionInfoSize = versionDLL.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfo     = versionDLL.NewProc("GetFileVersionInfoW")
	procVerQueryValue          = versionDLL.NewProc("VerQueryValueW")
	procEnumChildWindows       = user32.NewProc("EnumChildWindows")

	exeDescCacheMu sync.RWMutex
	exeDescCache   = make(map[string]string)

	uwpChildCb = syscall.NewCallback(enumUWPChildProc)
)

// readExecutableDisplayName reads FileDescription (falling back to ProductName) from a
// Windows executable's embedded PE version resource, caching results per path.
func readExecutableDisplayName(execPath string) string {
	if execPath == "" {
		return ""
	}
	key := strings.ToLower(execPath)

	exeDescCacheMu.RLock()
	if cached, ok := exeDescCache[key]; ok {
		exeDescCacheMu.RUnlock()
		return cached
	}
	exeDescCacheMu.RUnlock()

	desc := queryPEVersionDisplayName(execPath)

	exeDescCacheMu.Lock()
	if len(exeDescCache) > 2048 {
		exeDescCache = make(map[string]string)
	}
	exeDescCache[key] = desc
	exeDescCacheMu.Unlock()
	return desc
}

func queryPEVersionDisplayName(execPath string) string {
	pathPtr, err := windows.UTF16PtrFromString(execPath)
	if err != nil {
		return ""
	}
	var handle uint32
	size, _, _ := procGetFileVersionInfoSize.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if size == 0 || size > 4*1024*1024 {
		return ""
	}

	buf := make([]byte, size)
	r, _, _ := procGetFileVersionInfo.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		size,
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if r == 0 {
		return ""
	}

	// Build candidate language/codepage prefixes from \VarFileInfo\Translation plus common defaults.
	var langs []string
	var transPtr uintptr
	var transLen uint32
	transSub, _ := windows.UTF16PtrFromString(`\VarFileInfo\Translation`)
	if ok, _, _ := procVerQueryValue.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(transSub)),
		uintptr(unsafe.Pointer(&transPtr)),
		uintptr(unsafe.Pointer(&transLen)),
	); ok != 0 && transPtr != 0 && transLen >= 4 {
		count := int(transLen / 4)
		if count > 4 {
			count = 4
		}
		pairs := unsafe.Slice((*uint16)(unsafe.Pointer(transPtr)), count*2)
		for i := 0; i < count; i++ {
			langs = append(langs, fmt.Sprintf("%04x%04x", pairs[i*2], pairs[i*2+1]))
		}
	}
	langs = append(langs, "040904b0", "040904e4", "000004b0")

	for _, field := range []string{"FileDescription", "ProductName"} {
		for _, lang := range langs {
			if val := queryVersionString(buf, fmt.Sprintf(`\StringFileInfo\%s\%s`, lang, field)); val != "" {
				return val
			}
		}
	}
	return ""
}

func queryVersionString(buf []byte, subBlock string) string {
	subPtr, err := windows.UTF16PtrFromString(subBlock)
	if err != nil {
		return ""
	}
	var valPtr uintptr
	var valLen uint32
	ok, _, _ := procVerQueryValue.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(subPtr)),
		uintptr(unsafe.Pointer(&valPtr)),
		uintptr(unsafe.Pointer(&valLen)),
	)
	if ok == 0 || valPtr == 0 || valLen == 0 {
		return ""
	}
	n := int(valLen)
	if n > 512 {
		n = 512
	}
	slice := unsafe.Slice((*uint16)(unsafe.Pointer(valPtr)), n)
	return strings.TrimSpace(syscall.UTF16ToString(slice))
}

type uwpEnumState struct {
	hostPID  uint32
	childPID uint32
	execPath string
}

func enumUWPChildProc(childHwnd uintptr, lParam uintptr) uintptr {
	st := (*uwpEnumState)(unsafe.Pointer(lParam))
	var pid uint32
	procGetWindowThreadProcessId.Call(childHwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 || pid == st.hostPID {
		return 1 // continue
	}
	exe := getProcessImagePath(pid)
	if exe == "" || strings.EqualFold(filepath.Base(exe), "ApplicationFrameHost.exe") {
		return 1 // continue
	}
	st.childPID = pid
	st.execPath = exe
	return 0 // stop, found real UWP app process
}

// unwrapUWPWindow resolves the real hosted UWP/Microsoft Store application process behind
// an ApplicationFrameHost.exe top-level window.
func unwrapUWPWindow(hwnd uintptr, hostPID uint32) (uint32, string, string) {
	st := uwpEnumState{hostPID: hostPID}
	procEnumChildWindows.Call(hwnd, uwpChildCb, uintptr(unsafe.Pointer(&st)))
	if st.childPID != 0 && st.execPath != "" {
		return st.childPID, st.execPath, filepath.Base(st.execPath)
	}
	return hostPID, "", ""
}
