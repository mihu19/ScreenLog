//go:build windows

package platform

import (
	"fmt"
	"path/filepath"
	"runtime"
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
	uwpEnumMu  sync.Mutex
	uwpEnumSeq uintptr
	uwpEnumMap = make(map[uintptr]*uwpEnumState)
)

// isLocalDriveExecutable rejects UNC and Windows device paths to avoid outbound SMB auth or stalls.
func isLocalDriveExecutable(execPath string) bool {
	if len(execPath) < 4 || strings.HasPrefix(execPath, `\\`) || strings.HasPrefix(execPath, `//`) {
		return false
	}
	drive := execPath[0]
	isLetter := (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')
	if !isLetter || execPath[1] != ':' || (execPath[2] != '\\' && execPath[2] != '/') {
		return false
	}
	rootPtr, err := windows.UTF16PtrFromString(string([]byte{drive, ':', '\\'}))
	if err != nil {
		return false
	}
	dt := windows.GetDriveType(rootPtr)
	return dt == windows.DRIVE_FIXED || dt == windows.DRIVE_REMOVABLE
}

func readExecutableDisplayName(execPath string) string {
	if !isLocalDriveExecutable(execPath) {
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
	defer runtime.KeepAlive(buf)

	base := uintptr(unsafe.Pointer(&buf[0]))
	bufLen := uintptr(len(buf))

	var langs []string
	var transPtr uintptr
	var transLen uint32
	transSub, _ := windows.UTF16PtrFromString(`\VarFileInfo\Translation`)
	if ok, _, _ := procVerQueryValue.Call(
		base,
		uintptr(unsafe.Pointer(transSub)),
		uintptr(unsafe.Pointer(&transPtr)),
		uintptr(unsafe.Pointer(&transLen)),
	); ok != 0 && transPtr >= base && transPtr < base+bufLen && transLen >= 4 {
		off := transPtr - base
		if off%2 == 0 {
			count := min(int(transLen/4), int((bufLen-off)/4), 4)
			if count > 0 {
				pairs := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[off])), count*2)
				for i := range count {
					langs = append(langs, fmt.Sprintf("%04x%04x", pairs[i*2], pairs[i*2+1]))
				}
			}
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
	if len(buf) < 2 {
		return ""
	}
	subPtr, err := windows.UTF16PtrFromString(subBlock)
	if err != nil {
		return ""
	}
	defer runtime.KeepAlive(buf)

	base := uintptr(unsafe.Pointer(&buf[0]))
	bufLen := uintptr(len(buf))

	var valPtr uintptr
	var valLen uint32
	ok, _, _ := procVerQueryValue.Call(
		base,
		uintptr(unsafe.Pointer(subPtr)),
		uintptr(unsafe.Pointer(&valPtr)),
		uintptr(unsafe.Pointer(&valLen)),
	)
	if ok == 0 || valPtr < base || valPtr >= base+bufLen || valLen == 0 {
		return ""
	}
	off := valPtr - base
	if off%2 != 0 {
		return ""
	}
	n := min(int(valLen), int((bufLen-off)/2), 512)
	if n <= 0 {
		return ""
	}
	return strings.TrimSpace(syscall.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[off])), n)))
}

type uwpEnumState struct {
	hostPID  uint32
	childPID uint32
	execPath string
}

func enumUWPChildProc(childHwnd, lParam uintptr) uintptr {
	uwpEnumMu.Lock()
	st := uwpEnumMap[lParam]
	uwpEnumMu.Unlock()
	if st == nil {
		return 0
	}

	var pid uint32
	procGetWindowThreadProcessId.Call(childHwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 || pid == st.hostPID {
		return 1
	}
	exe := getProcessImagePath(pid)
	if exe == "" || strings.EqualFold(filepath.Base(exe), "ApplicationFrameHost.exe") {
		return 1
	}
	st.childPID = pid
	st.execPath = exe
	return 0
}

func unwrapUWPWindow(hwnd uintptr, hostPID uint32) (uint32, string, string) {
	st := &uwpEnumState{hostPID: hostPID}

	uwpEnumMu.Lock()
	uwpEnumSeq++
	if uwpEnumSeq == 0 {
		uwpEnumSeq = 1
	}
	tok := uwpEnumSeq
	uwpEnumMap[tok] = st
	uwpEnumMu.Unlock()

	defer func() {
		uwpEnumMu.Lock()
		delete(uwpEnumMap, tok)
		uwpEnumMu.Unlock()
	}()

	procEnumChildWindows.Call(hwnd, uwpChildCb, tok)
	if st.childPID != 0 && st.execPath != "" {
		return st.childPID, st.execPath, filepath.Base(st.execPath)
	}
	return hostPID, "", ""
}
