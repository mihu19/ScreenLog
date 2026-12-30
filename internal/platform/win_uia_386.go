//go:build windows && 386

package platform

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ole32                = windows.NewLazySystemDLL("ole32.dll")
	procCoInitializeEx   = ole32.NewProc("CoInitializeEx")
	procCoUninitialize   = ole32.NewProc("CoUninitialize")
	procCoCreateInstance = ole32.NewProc("CoCreateInstance")
)

const clsctxInprocServer = 0x1

func comMethod(obj uintptr, index uintptr) uintptr {
	vtbl := *(*uintptr)(unsafe.Pointer(obj))
	return *(*uintptr)(unsafe.Pointer(vtbl + index*unsafe.Sizeof(uintptr(0))))
}

func comRelease(obj uintptr) {
	if obj == 0 {
		return
	}
	syscall.SyscallN(comMethod(obj, 2), obj)
}

type fallbackUIA386 struct{}

func NewBrowserTabExtractor() BrowserTabExtractor { return &fallbackUIA386{} }

func (f *fallbackUIA386) Extract(_ uintptr, processName, windowTitle string) (BrowserTabInfo, error) {
	fam, _ := DetectBrowserFamily(processName)
	return BrowserTabInfo{
		PageTitle:   CleanBrowserTitle(windowTitle),
		Browser:     fam,
		IsIncognito: DetectIncognitoFromTitle(windowTitle),
	}, nil
}

func (f *fallbackUIA386) Close() {}
