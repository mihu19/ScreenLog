//go:build windows && (amd64 || arm64)

package platform

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ole32    = windows.NewLazySystemDLL("ole32.dll")
	oleaut32 = windows.NewLazySystemDLL("oleaut32.dll")

	procCoInitializeEx   = ole32.NewProc("CoInitializeEx")
	procCoUninitialize   = ole32.NewProc("CoUninitialize")
	procCoCreateInstance = ole32.NewProc("CoCreateInstance")
	procVariantClear     = oleaut32.NewProc("VariantClear")
	procSysStringLen     = oleaut32.NewProc("SysStringLen")
)

const (
	coinitMultithreaded = 0x0
	clsctxInprocServer  = 0x1

	treeScopeDescendants = 0x4

	uiaControlTypePropertyID  = 30003
	uiaNamePropertyID         = 30005
	uiaAutomationIDPropertyID = 30011
	uiaValueValuePropertyID   = 30045

	uiaEditControlTypeID     = 50004
	uiaDocumentControlTypeID = 50030

	vtI4   uint16 = 3
	vtBSTR uint16 = 8
)

var (
	clsidCUIAutomation = windows.GUID{
		Data1: 0xFF48DBA4,
		Data2: 0x60EF,
		Data3: 0x4201,
		Data4: [8]byte{0xAA, 0x87, 0x54, 0x10, 0x3E, 0xEF, 0x59, 0x4E},
	}
	iidIUIAutomation = windows.GUID{
		Data1: 0x30CBE57D,
		Data2: 0xD9D0,
		Data3: 0x452A,
		Data4: [8]byte{0xAB, 0x13, 0x7A, 0xC5, 0xAC, 0x48, 0x25, 0xEE},
	}

	knownURLSchemes = []string{
		"http://", "https://", "file://", "chrome://", "edge://",
		"about:", "brave://", "opera://", "vivaldi://",
	}

	addressBarNameSubstrings = []string{
		"address and search",
		"address bar",
		"search with",
		"barre d'adresse",
		"barra de direcciones",
		"adressleiste",
	}
)

func hrFailed(hr uintptr) bool {
	return int32(hr) < 0
}

// comVariant matches the 24-byte Windows amd64/arm64 VARIANT layout.
type comVariant struct {
	vt  uint16
	r1  uint16
	r2  uint16
	r3  uint16
	val uintptr
	pad uintptr
}

func (v *comVariant) clear() {
	procVariantClear.Call(uintptr(unsafe.Pointer(v)))
}

func (v *comVariant) asString() string {
	if v.vt != vtBSTR || v.val == 0 {
		return ""
	}
	n, _, _ := procSysStringLen.Call(v.val)
	charLen := min(int(uint32(n)), 4096)
	if charLen <= 0 {
		return ""
	}
	return syscall.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(v.val)), charLen))
}

func comMethod(obj, index uintptr) uintptr {
	vtbl := *(*uintptr)(unsafe.Pointer(obj))
	return *(*uintptr)(unsafe.Pointer(vtbl + index*unsafe.Sizeof(uintptr(0))))
}

func comRelease(obj uintptr) {
	if obj != 0 {
		syscall.SyscallN(comMethod(obj, 2), obj)
	}
}

type uiaRequest struct {
	hwnd        uintptr
	processName string
	windowTitle string
	resp        chan uiaResponse
}

type uiaResponse struct {
	res BrowserTabInfo
	err error
}

type WindowsUIAExtractor struct {
	reqCh   chan uiaRequest
	closeCh chan struct{}
	once    sync.Once
}

func NewBrowserTabExtractor() BrowserTabExtractor {
	e := &WindowsUIAExtractor{
		reqCh:   make(chan uiaRequest, 4),
		closeCh: make(chan struct{}),
	}
	go e.worker()
	return e
}

func (e *WindowsUIAExtractor) Close() {
	e.once.Do(func() { close(e.closeCh) })
}

func (e *WindowsUIAExtractor) Extract(hwnd uintptr, processName, windowTitle string) (BrowserTabInfo, error) {
	resp := make(chan uiaResponse, 1)
	select {
	case <-e.closeCh:
		return BrowserTabInfo{}, errors.New("uia extractor closed")
	case e.reqCh <- uiaRequest{hwnd: hwnd, processName: processName, windowTitle: windowTitle, resp: resp}:
	default:
		return BrowserTabInfo{}, errors.New("uia extractor busy")
	}
	select {
	case r := <-resp:
		return r.res, r.err
	case <-e.closeCh:
		return BrowserTabInfo{}, errors.New("uia extractor closed")
	}
}

func (e *WindowsUIAExtractor) worker() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded)
	if int32(hr) == 0 || int32(hr) == 1 {
		defer procCoUninitialize.Call()
	}

	var uia uintptr
	hr, _, _ = procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidCUIAutomation)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIUIAutomation)),
		uintptr(unsafe.Pointer(&uia)),
	)
	if hrFailed(hr) || uia == 0 {
		for {
			select {
			case <-e.closeCh:
				return
			case req := <-e.reqCh:
				fam, _ := DetectBrowserFamily(req.processName)
				req.resp <- uiaResponse{
					res: BrowserTabInfo{
						PageTitle:   CleanBrowserTitle(req.windowTitle),
						Browser:     fam,
						IsIncognito: DetectIncognitoFromTitle(req.windowTitle),
					},
				}
			}
		}
	}
	defer comRelease(uia)

	editCond := createControlTypeCond(uia, uiaEditControlTypeID)
	defer comRelease(editCond)
	docCond := createControlTypeCond(uia, uiaDocumentControlTypeID)
	defer comRelease(docCond)

	for {
		select {
		case <-e.closeCh:
			return
		case req := <-e.reqCh:
			res, err := queryBrowserTab(uia, editCond, docCond, req.hwnd, req.processName, req.windowTitle)
			req.resp <- uiaResponse{res: res, err: err}
		}
	}
}

func createControlTypeCond(uia uintptr, controlType int32) uintptr {
	// IUIAutomation::CreatePropertyCondition (vtable 23).
	var cond uintptr
	v := comVariant{vt: vtI4, val: uintptr(controlType)}
	hr, _, _ := syscall.SyscallN(
		comMethod(uia, 23),
		uia,
		uintptr(uiaControlTypePropertyID),
		uintptr(unsafe.Pointer(&v)),
		uintptr(unsafe.Pointer(&cond)),
	)
	if hrFailed(hr) {
		comRelease(cond)
		return 0
	}
	return cond
}

func queryBrowserTab(uia, editCond, docCond, hwnd uintptr, processName, windowTitle string) (BrowserTabInfo, error) {
	fam, _ := DetectBrowserFamily(processName)
	out := BrowserTabInfo{
		PageTitle:   CleanBrowserTitle(windowTitle),
		Browser:     fam,
		IsIncognito: DetectIncognitoFromTitle(windowTitle),
	}
	if hwnd == 0 {
		return out, nil
	}

	// IUIAutomation::ElementFromHandle (vtable 6).
	var elem uintptr
	hr, _, _ := syscall.SyscallN(comMethod(uia, 6), uia, hwnd, uintptr(unsafe.Pointer(&elem)))
	if hrFailed(hr) || elem == 0 {
		comRelease(elem)
		return out, nil
	}
	defer comRelease(elem)

	if editCond != 0 {
		if urlStr := findURLInEditControls(elem, editCond); urlStr != "" {
			out.URL = urlStr
			return out, nil
		}
	}
	if docCond != 0 {
		if urlStr := findURLInDocumentControls(elem, docCond); urlStr != "" {
			out.URL = urlStr
			return out, nil
		}
	}
	return out, nil
}

func isAddressBarName(name string) bool {
	if name == "address" || name == "location" || name == "url" {
		return true
	}
	for _, sub := range addressBarNameSubstrings {
		if strings.Contains(name, sub) {
			return true
		}
	}
	return false
}

func findURLInEditControls(root, editCond uintptr) string {
	// IUIAutomationElement::FindAll (vtable 6).
	var arr uintptr
	hr, _, _ := syscall.SyscallN(comMethod(root, 6), root, uintptr(treeScopeDescendants), editCond, uintptr(unsafe.Pointer(&arr)))
	if hrFailed(hr) || arr == 0 {
		comRelease(arr)
		return ""
	}
	defer comRelease(arr)

	var length int32
	hr, _, _ = syscall.SyscallN(comMethod(arr, 3), arr, uintptr(unsafe.Pointer(&length)))
	if hrFailed(hr) || length <= 0 {
		return ""
	}
	length = min(length, 24)

	for i := range length {
		var item uintptr
		hr, _, _ := syscall.SyscallN(comMethod(arr, 4), arr, uintptr(i), uintptr(unsafe.Pointer(&item)))
		if hrFailed(hr) || item == 0 {
			comRelease(item)
			continue
		}
		autoID := strings.ToLower(getElementStringProp(item, uiaAutomationIDPropertyID))
		name := strings.ToLower(getElementStringProp(item, uiaNamePropertyID))
		val := strings.TrimSpace(getElementStringProp(item, uiaValueValuePropertyID))
		comRelease(item)

		if val == "" {
			continue
		}
		if autoID == "urlbar-input" || autoID == "addressbar" || strings.Contains(autoID, "omnibox") {
			if looksLikeURL(val) {
				return normalizeExtractedURL(val)
			}
			continue
		}
		// Match explicit address-bar names only so web form inputs are never harvested.
		if isAddressBarName(name) && looksLikeURL(val) {
			return normalizeExtractedURL(val)
		}
	}
	return ""
}

func findURLInDocumentControls(root, docCond uintptr) string {
	var arr uintptr
	hr, _, _ := syscall.SyscallN(comMethod(root, 6), root, uintptr(treeScopeDescendants), docCond, uintptr(unsafe.Pointer(&arr)))
	if hrFailed(hr) || arr == 0 {
		comRelease(arr)
		return ""
	}
	defer comRelease(arr)

	var length int32
	hr, _, _ = syscall.SyscallN(comMethod(arr, 3), arr, uintptr(unsafe.Pointer(&length)))
	if hrFailed(hr) || length <= 0 {
		return ""
	}
	length = min(length, 6)

	for i := range length {
		var item uintptr
		hr, _, _ := syscall.SyscallN(comMethod(arr, 4), arr, uintptr(i), uintptr(unsafe.Pointer(&item)))
		if hrFailed(hr) || item == 0 {
			comRelease(item)
			continue
		}
		val := strings.TrimSpace(getElementStringProp(item, uiaValueValuePropertyID))
		comRelease(item)
		if val != "" && looksLikeURL(val) {
			return normalizeExtractedURL(val)
		}
	}
	return ""
}

func getElementStringProp(elem uintptr, propID int32) string {
	// IUIAutomationElement::GetCurrentPropertyValue (vtable 10).
	var v comVariant
	hr, _, _ := syscall.SyscallN(comMethod(elem, 10), elem, uintptr(propID), uintptr(unsafe.Pointer(&v)))
	defer v.clear()
	if hrFailed(hr) {
		return ""
	}
	return v.asString()
}

func hasKnownURLScheme(lower string) bool {
	for _, scheme := range knownURLSchemes {
		if strings.HasPrefix(lower, scheme) {
			return true
		}
	}
	return false
}

func looksLikeURL(s string) bool {
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	lower := strings.ToLower(s)
	if hasKnownURLScheme(lower) {
		return true
	}
	if strings.Contains(lower, "@") {
		return false
	}
	return strings.Contains(lower, ".") && len(lower) >= 4 && len(lower) < 2048
}

func normalizeExtractedURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || hasKnownURLScheme(strings.ToLower(raw)) {
		return raw
	}
	if strings.Contains(raw, ".") && !strings.ContainsAny(raw, " \t") {
		return "https://" + raw
	}
	return raw
}
