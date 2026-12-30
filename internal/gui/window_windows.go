//go:build windows

package gui

import (
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	comctl32 = windows.NewLazySystemDLL("comctl32.dll")
	uxtheme  = windows.NewLazySystemDLL("uxtheme.dll")

	procSetProcessDPIAware   = user32.NewProc("SetProcessDPIAware")
	procGetDpiForWindow      = user32.NewProc("GetDpiForWindow")
	procRegisterClassExW     = user32.NewProc("RegisterClassExW")
	procCreateWindowExW      = user32.NewProc("CreateWindowExW")
	procDefWindowProcW       = user32.NewProc("DefWindowProcW")
	procShowWindow           = user32.NewProc("ShowWindow")
	procUpdateWindow         = user32.NewProc("UpdateWindow")
	procGetMessageW          = user32.NewProc("GetMessageW")
	procTranslateMessage     = user32.NewProc("TranslateMessage")
	procDispatchMessageW     = user32.NewProc("DispatchMessageW")
	procPostQuitMessage      = user32.NewProc("PostQuitMessage")
	procPostMessageW         = user32.NewProc("PostMessageW")
	procSendMessageW         = user32.NewProc("SendMessageW")
	procInvalidateRect       = user32.NewProc("InvalidateRect")
	procBeginPaint           = user32.NewProc("BeginPaint")
	procEndPaint             = user32.NewProc("EndPaint")
	procGetClientRect        = user32.NewProc("GetClientRect")
	procGetSystemMetrics     = user32.NewProc("GetSystemMetrics")
	procLoadCursorW          = user32.NewProc("LoadCursorW")
	procSetCursor            = user32.NewProc("SetCursor")
	procGetWindowTextLengthW = user32.NewProc("GetWindowTextLengthW")
	procGetWindowTextW       = user32.NewProc("GetWindowTextW")
	procSetTimer             = user32.NewProc("SetTimer")
	procKillTimer            = user32.NewProc("KillTimer")
	procDrawTextW            = user32.NewProc("DrawTextW")
	procFillRect             = user32.NewProc("FillRect")
	procFindWindowW          = user32.NewProc("FindWindowW")
	procSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	procMoveWindow           = user32.NewProc("MoveWindow")
	procGetModuleHandleW     = kernel32.NewProc("GetModuleHandleW")

	procInitCommonControlsEx = comctl32.NewProc("InitCommonControlsEx")
	procSetWindowTheme       = uxtheme.NewProc("SetWindowTheme")

	procCreateCompatibleDC     = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap = gdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject           = gdi32.NewProc("SelectObject")
	procDeleteObject           = gdi32.NewProc("DeleteObject")
	procDeleteDC               = gdi32.NewProc("DeleteDC")
	procBitBlt                 = gdi32.NewProc("BitBlt")
	procCreateSolidBrush       = gdi32.NewProc("CreateSolidBrush")
	procCreatePen              = gdi32.NewProc("CreatePen")
	procGetStockObject         = gdi32.NewProc("GetStockObject")
	procRoundRect              = gdi32.NewProc("RoundRect")
	procRectangle              = gdi32.NewProc("Rectangle")
	procEllipse                = gdi32.NewProc("Ellipse")
	procMoveToEx               = gdi32.NewProc("MoveToEx")
	procLineTo                 = gdi32.NewProc("LineTo")
	procSetBkMode              = gdi32.NewProc("SetBkMode")
	procSetBkColor             = gdi32.NewProc("SetBkColor")
	procSetTextColor           = gdi32.NewProc("SetTextColor")
	procCreateFontW            = gdi32.NewProc("CreateFontW")
)

const (
	wsOverlappedWindow = 0x00CF0000
	wsChild            = 0x40000000
	wsVisible          = 0x10000000
	wsTabStop          = 0x00010000
	wsClipChildren     = 0x02000000

	esAutoHScroll  = 0x0080
	enChange       = 0x0300
	emSetCueBanner = 0x1501

	lvsReport        = 0x0001
	lvsSingleSel     = 0x0004
	lvsShowSelAlways = 0x0008

	lvsExFullRowSelect = 0x00000020
	lvsExDoubleBuffer  = 0x00010000

	lvmDeleteAllItems           = 0x1009
	lvmDeleteColumn             = 0x101C
	lvmSetExtendedListViewStyle = 0x1036
	lvmInsertItemW              = 0x104D
	lvmInsertColumnW            = 0x1061
	lvmSetItemTextW             = 0x1074

	lvcfFmt     = 0x0001
	lvcfWidth   = 0x0002
	lvcfText    = 0x0004
	lvcfSubItem = 0x0008
	lvfmtLeft   = 0x0000
	lvfmtRight  = 0x0001
	lvifText    = 0x0001

	wmDestroy       = 0x0002
	wmSize          = 0x0005
	wmSetRedraw     = 0x000B
	wmPaint         = 0x000F
	wmEraseBkgnd    = 0x0014
	wmSetCursor     = 0x0020
	wmGetMinMaxInfo = 0x0024
	wmSetFont       = 0x0030
	wmNotify        = 0x004E
	wmCommand       = 0x0111
	wmTimer         = 0x0113

	lvnColumnClick = -108
	wmCtlColorEdit = 0x0133
	wmMouseMove    = 0x0200
	wmLButtonUp    = 0x0202
	wmAppRefresh   = 0x8001

	swShow    = 5
	swRestore = 9

	smCXScreen = 0
	smCYScreen = 1

	idcArrow = 32512
	idcHand  = 32649

	transparentBk    = 1
	nullBrushStock   = 5
	srcCopy          = 0x00CC0020
	psSolid          = 0
	cleartypeQuality = 5
	fwNormal         = 400
	fwSemiBold       = 600
	fwBold           = 700

	dtLeft        = 0x00000000
	dtCenter      = 0x00000001
	dtRight       = 0x00000002
	dtVCenter     = 0x00000004
	dtSingleLine  = 0x00000020
	dtEndEllipsis = 0x00008000

	timerIDAutoRefresh = 1
	timerIDSearch      = 2

	idSearchEdit = 201
	idListView   = 202

	explorerClassName = "ScreenLogExplorerGUI"
)

func rgb(r, g, b byte) uintptr {
	return uintptr(uint32(r) | uint32(g)<<8 | uint32(b)<<16)
}

var (
	colWhite      = rgb(255, 255, 255)
	colChromeBg   = rgb(243, 243, 243)
	colSummaryBg  = rgb(250, 250, 250)
	colBorder     = rgb(225, 225, 225)
	colInputBord  = rgb(204, 204, 204)
	colText       = rgb(26, 26, 26)
	colMuted      = rgb(96, 96, 96)
	colSelFill    = rgb(204, 232, 255)
	colHoverFill  = rgb(229, 243, 255)
	colAccentBlue = rgb(0, 120, 212)
	colIconBlueLt = rgb(147, 197, 253)
	colIconIndigo = rgb(59, 91, 219)
	colIconIndLt  = rgb(219, 228, 255)
	colIconGlobe  = rgb(2, 132, 199)
	colIconGlbLt  = rgb(224, 242, 254)
	colIconHist   = rgb(180, 83, 9)
	colIconHistLt = rgb(254, 243, 199)
	colIconSess   = rgb(16, 124, 16)
	colIconSessLt = rgb(134, 239, 172)
	colGreen      = rgb(16, 124, 16)
	colGreenBg    = rgb(223, 246, 221)
	colAmber      = rgb(157, 93, 0)
	colAmberBg    = rgb(255, 244, 206)
	colRed        = rgb(196, 43, 28)
	colRedBg      = rgb(253, 231, 233)
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type winRect struct {
	Left, Top, Right, Bottom int32
}

func (r winRect) contains(x, y int32) bool {
	return x >= r.Left && x <= r.Right && y >= r.Top && y <= r.Bottom
}

func lParamCoords(lParam uintptr) (int32, int32) {
	return int32(int16(lParam & 0xFFFF)), int32(int16((lParam >> 16) & 0xFFFF))
}

type winPoint struct {
	X, Y int32
}

type minMaxInfo struct {
	PtReserved     winPoint
	PtMaxSize      winPoint
	PtMaxPosition  winPoint
	PtMinTrackSize winPoint
	PtMaxTrackSize winPoint
}

type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type paintStruct struct {
	HDC         uintptr
	FErase      int32
	RcPaint     winRect
	FRestore    int32
	FIncUpdate  int32
	RgbReserved [32]byte
}

type initCommonControlsEx struct {
	DwSize uint32
	DwICC  uint32
}

type lvColumnW struct {
	Mask       uint32
	Fmt        int32
	CX         int32
	PszText    *uint16
	CchTextMax int32
	ISubItem   int32
	IImage     int32
	IOrder     int32
	CXMin      int32
	CXDefault  int32
	CXIdeal    int32
}

type lvItemW struct {
	Mask       uint32
	IItem      int32
	ISubItem   int32
	State      uint32
	StateMask  uint32
	PszText    *uint16
	CchTextMax int32
	IImage     int32
	LParam     uintptr
	IIndent    int32
	IGroupID   int32
	CColumns   uint32
	PuColumns  *uint32
	PiColFmt   *int32
	IGroup     int32
}

type nmHdr struct {
	HWndFrom uintptr
	IDFrom   uintptr
	Code     int32
}

type nmListView struct {
	Hdr       nmHdr
	IItem     int32
	ISubItem  int32
	UNewState uint32
	UOldState uint32
	UChanged  uint32
	PtAction  winPoint
	LParam    uintptr
}

type uiHitBox struct {
	id   string
	rect winRect
}

type navEntry struct {
	id    string
	label string
}

var navEntries = []navEntry{
	{id: "overview", label: "Overview"},
	{id: "apps", label: "App Usage"},
	{id: "domains", label: "Web Domains"},
	{id: "browser", label: "Browser History"},
	{id: "sessions", label: "Sessions"},
}

type colSpec struct {
	title string
	width int32
	right bool
}

type explorerWindow struct {
	client     *Client
	hwnd       uintptr
	searchEdit uintptr
	listView   uintptr
	dpi        int32

	fontUI     uintptr
	fontUIBold uintptr
	fontSmall  uintptr
	fontKPI    uintptr
	whiteBrush uintptr

	curArrow uintptr
	curHand  uintptr

	mu           sync.Mutex
	activeNav    string
	rangeDays    int
	selectedDate string
	appSortBy    string
	appSortDesc  bool
	searchText   string
	snap         *ExplorerSnapshot
	itemCount    int
	calBtnRect   winRect

	currentColCount int
	renderedNav     string
	hitBoxes        []uiHitBox
	hoverID         string
}

var activeWin *explorerWindow

func centeredOrigin(screenW, screenH, w, h int32) (int32, int32) {
	return max((screenW-w)/2, 20), max((screenH-h)/2, 20)
}

func Run(bindAddr string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	procSetProcessDPIAware.Call()

	icc := initCommonControlsEx{
		DwSize: uint32(unsafe.Sizeof(initCommonControlsEx{})),
		DwICC:  0x00000001,
	}
	procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))

	classPtr, _ := windows.UTF16PtrFromString(explorerClassName)
	if existing, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(classPtr)), 0); existing != 0 {
		procShowWindow.Call(existing, swRestore)
		procSetForegroundWindow.Call(existing)
		return nil
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	curArrow, _, _ := procLoadCursorW.Call(0, idcArrow)
	curHand, _, _ := procLoadCursorW.Call(0, idcHand)

	app := &explorerWindow{
		client:      NewClient(bindAddr),
		dpi:         96,
		curArrow:    curArrow,
		curHand:     curHand,
		activeNav:   "overview",
		rangeDays:   7,
		appSortBy:   "time",
		appSortDesc: true,
	}
	activeWin = app

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		style:         0x0003,
		lpfnWndProc:   syscall.NewCallback(explorerWndProc),
		hInstance:     hInst,
		hCursor:       curArrow,
		lpszClassName: classPtr,
	}
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("RegisterClassExW: %w", err)
	}

	titlePtr, _ := windows.UTF16PtrFromString("ScreenLog")
	screenW, _, _ := procGetSystemMetrics.Call(smCXScreen)
	screenH, _, _ := procGetSystemMetrics.Call(smCYScreen)
	w, h := int32(1040), int32(650)
	x, y := centeredOrigin(int32(screenW), int32(screenH), w, h)

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(classPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		wsOverlappedWindow|wsClipChildren,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW: %w", err)
	}
	app.hwnd = hwnd

	if procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 {
			app.dpi = int32(d)
			sw, sh := app.s(1040), app.s(650)
			sx, sy := centeredOrigin(int32(screenW), int32(screenH), sw, sh)
			procMoveWindow.Call(hwnd, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0)
		}
	}

	app.initControls(hInst)
	app.layoutChildren()

	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)

	procSetTimer.Call(hwnd, timerIDAutoRefresh, 5000, 0)
	app.refreshAsync()

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
	return nil
}

func (a *explorerWindow) s(px int32) int32 {
	return (px * a.dpi) / 96
}

func (a *explorerWindow) makeFont(pt, weight int32) uintptr {
	face, _ := windows.UTF16PtrFromString("Segoe UI")
	height := -((pt * a.dpi) / 72)
	f, _, _ := procCreateFontW.Call(
		uintptr(height), 0, 0, 0, uintptr(weight),
		0, 0, 0, 0, 0, 0, cleartypeQuality, 0,
		uintptr(unsafe.Pointer(face)),
	)
	return f
}

func (a *explorerWindow) initControls(hInst uintptr) {
	a.fontUI = a.makeFont(9, fwNormal)
	a.fontUIBold = a.makeFont(9, fwSemiBold)
	a.fontSmall = a.makeFont(8, fwNormal)
	a.fontKPI = a.makeFont(13, fwBold)
	a.whiteBrush, _, _ = procCreateSolidBrush.Call(colWhite)

	editCls, _ := windows.UTF16PtrFromString("EDIT")
	emptyStr, _ := windows.UTF16PtrFromString("")
	a.searchEdit, _, _ = procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(editCls)),
		uintptr(unsafe.Pointer(emptyStr)),
		wsChild|wsVisible|wsTabStop|esAutoHScroll,
		0, 0, 180, 22,
		a.hwnd, idSearchEdit, hInst, 0,
	)
	if a.searchEdit != 0 {
		procSendMessageW.Call(a.searchEdit, wmSetFont, a.fontUI, 1)
		cue, _ := windows.UTF16PtrFromString("Search current view...")
		procSendMessageW.Call(a.searchEdit, emSetCueBanner, 1, uintptr(unsafe.Pointer(cue)))
	}

	lvCls, _ := windows.UTF16PtrFromString("SysListView32")
	a.listView, _, _ = procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(lvCls)),
		uintptr(unsafe.Pointer(emptyStr)),
		wsChild|wsVisible|wsTabStop|lvsReport|lvsSingleSel|lvsShowSelAlways,
		0, 0, 400, 400,
		a.hwnd, idListView, hInst, 0,
	)
	if a.listView != 0 {
		procSendMessageW.Call(a.listView, wmSetFont, a.fontUI, 1)
		procSendMessageW.Call(a.listView, lvmSetExtendedListViewStyle, 0, lvsExFullRowSelect|lvsExDoubleBuffer)
		if procSetWindowTheme.Find() == nil {
			themeName, _ := windows.UTF16PtrFromString("Explorer")
			procSetWindowTheme.Call(a.listView, uintptr(unsafe.Pointer(themeName)), 0)
		}
	}
}

func (a *explorerWindow) cleanup() {
	if activeCal != nil && activeCal.hwnd != 0 {
		procDestroyWindow.Call(activeCal.hwnd)
	}
	procKillTimer.Call(a.hwnd, timerIDAutoRefresh)
	procKillTimer.Call(a.hwnd, timerIDSearch)
	for _, obj := range []uintptr{a.fontUI, a.fontUIBold, a.fontSmall, a.fontKPI, a.whiteBrush} {
		if obj != 0 {
			procDeleteObject.Call(obj)
		}
	}
}

func (a *explorerWindow) cmdBarH() int32    { return a.s(40) }
func (a *explorerWindow) addrBarH() int32   { return a.s(36) }
func (a *explorerWindow) statusBarH() int32 { return a.s(26) }
func (a *explorerWindow) navPaneW() int32   { return a.s(200) }
func (a *explorerWindow) summaryH() int32   { return a.s(66) }
func (a *explorerWindow) searchBoxW() int32 { return a.s(240) }

func (a *explorerWindow) layoutChildren() {
	var rc winRect
	procGetClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&rc)))
	w := rc.Right - rc.Left
	h := rc.Bottom - rc.Top
	if w <= 0 || h <= 0 {
		return
	}

	if a.searchEdit != 0 {
		searchW := a.searchBoxW()
		sx := w - searchW - a.s(12) + a.s(10)
		sy := a.cmdBarH() + a.s(8)
		sw := searchW - a.s(20)
		sh := a.addrBarH() - a.s(16)
		procMoveWindow.Call(a.searchEdit, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 1)
	}

	a.mu.Lock()
	nav := a.activeNav
	a.mu.Unlock()

	lvX := a.navPaneW() + 1
	lvY := a.cmdBarH() + a.addrBarH() + 1
	if nav == "overview" {
		lvY += a.summaryH()
	}
	lvW := max(w-lvX, 50)
	lvH := max(h-a.statusBarH()-lvY, 50)
	if a.listView != 0 {
		procMoveWindow.Call(a.listView, uintptr(lvX), uintptr(lvY), uintptr(lvW), uintptr(lvH), 1)
	}
}

func (a *explorerWindow) readSearchBox() string {
	if a.searchEdit == 0 {
		return ""
	}
	n, _, _ := procGetWindowTextLengthW.Call(a.searchEdit)
	if n == 0 {
		return ""
	}
	n = min(n, 256)
	buf := make([]uint16, n+1)
	procGetWindowTextW.Call(a.searchEdit, uintptr(unsafe.Pointer(&buf[0])), n+1)
	return strings.ReplaceAll(syscall.UTF16ToString(buf), "\x00", "")
}

func (a *explorerWindow) postRefresh() {
	if a.hwnd != 0 {
		procPostMessageW.Call(a.hwnd, wmAppRefresh, 0, 0)
	}
}

func (a *explorerWindow) refreshAsync() {
	a.mu.Lock()
	days, selDate, search := a.rangeDays, a.selectedDate, a.searchText
	a.mu.Unlock()

	go func() {
		snap, err := a.client.FetchAll(days, selDate, search)
		a.mu.Lock()
		if err != nil {
			a.snap = &ExplorerSnapshot{Online: false}
		} else {
			a.snap = snap
		}
		a.mu.Unlock()
		a.postRefresh()
	}()
}

func (a *explorerWindow) columnsForNav(nav string) []colSpec {
	tz := TimezoneLabel(time.Now())
	switch nav {
	case "overview":
		return []colSpec{
			{title: "Date (" + tz + ")", width: a.s(130)},
			{title: "Active Time", width: a.s(120), right: true},
			{title: "Idle Time", width: a.s(110), right: true},
			{title: "Top Application", width: a.s(260)},
			{title: "Browser Tabs", width: a.s(110), right: true},
		}
	case "apps":
		a.mu.Lock()
		sortBy, sortDesc := a.appSortBy, a.appSortDesc
		a.mu.Unlock()
		arrow := func(col string) string {
			if sortBy != col {
				return ""
			}
			if sortDesc {
				return " v"
			}
			return " ^"
		}
		return []colSpec{
			{title: "Application" + arrow("name"), width: a.s(165)},
			{title: "Active Time" + arrow("time"), width: a.s(105), right: true},
			{title: "Share", width: a.s(70), right: true},
			{title: "Sessions" + arrow("sessions"), width: a.s(78), right: true},
			{title: "Last Used (" + tz + ")" + arrow("date"), width: a.s(165)},
			{title: "Recent Window Title", width: a.s(240)},
		}
	case "domains":
		return []colSpec{
			{title: "Domain", width: a.s(320)},
			{title: "Active Time", width: a.s(130), right: true},
			{title: "Sessions", width: a.s(100), right: true},
		}
	case "browser":
		return []colSpec{
			{title: "Time (" + tz + ")", width: a.s(155)},
			{title: "Browser", width: a.s(85)},
			{title: "Page Title", width: a.s(260)},
			{title: "URL", width: a.s(310)},
			{title: "Mode", width: a.s(80)},
		}
	case "sessions":
		return []colSpec{
			{title: "Start (" + tz + ")", width: a.s(155)},
			{title: "Duration", width: a.s(90), right: true},
			{title: "Application", width: a.s(165)},
			{title: "Window / Tab Title", width: a.s(265)},
			{title: "Domain", width: a.s(150)},
		}
	default:
		return nil
	}
}

func (a *explorerWindow) setListColumns(cols []colSpec) {
	for i := a.currentColCount - 1; i >= 0; i-- {
		procSendMessageW.Call(a.listView, lvmDeleteColumn, uintptr(i), 0)
	}
	for i, c := range cols {
		txt, _ := windows.UTF16PtrFromString(c.title)
		fmtFlag := int32(lvfmtLeft)
		if c.right {
			fmtFlag = lvfmtRight
		}
		col := lvColumnW{
			Mask:     lvcfFmt | lvcfWidth | lvcfText | lvcfSubItem,
			Fmt:      fmtFlag,
			CX:       c.width,
			PszText:  txt,
			ISubItem: int32(i),
		}
		procSendMessageW.Call(a.listView, lvmInsertColumnW, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}
	a.currentColCount = len(cols)
}

func (a *explorerWindow) addListRow(rowIdx int, values []string) {
	if len(values) == 0 {
		return
	}
	first, _ := windows.UTF16PtrFromString(strings.ReplaceAll(values[0], "\x00", ""))
	it := lvItemW{
		Mask:    lvifText,
		IItem:   int32(rowIdx),
		PszText: first,
	}
	procSendMessageW.Call(a.listView, lvmInsertItemW, 0, uintptr(unsafe.Pointer(&it)))

	for col := 1; col < len(values); col++ {
		sub, _ := windows.UTF16PtrFromString(strings.ReplaceAll(values[col], "\x00", ""))
		subItem := lvItemW{
			ISubItem: int32(col),
			PszText:  sub,
		}
		procSendMessageW.Call(a.listView, lvmSetItemTextW, uintptr(rowIdx), uintptr(unsafe.Pointer(&subItem)))
	}
}

func displayAppName(appName, processName string) string {
	if strings.TrimSpace(appName) != "" {
		return appName
	}
	return processName
}

func matchesSearch(q string, fields ...string) bool {
	if q == "" {
		return true
	}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

func (a *explorerWindow) populateListView() {
	if a.listView == 0 {
		return
	}

	a.mu.Lock()
	nav := a.activeNav
	snap := a.snap
	q := strings.ToLower(strings.TrimSpace(a.searchText))
	a.mu.Unlock()

	procSendMessageW.Call(a.listView, wmSetRedraw, 0, 0)
	defer func() {
		procSendMessageW.Call(a.listView, wmSetRedraw, 1, 0)
		procInvalidateRect.Call(a.listView, 0, 1)
	}()

	if a.renderedNav != nav {
		a.setListColumns(a.columnsForNav(nav))
		a.renderedNav = nav
	}
	procSendMessageW.Call(a.listView, lvmDeleteAllItems, 0, 0)

	if snap == nil || !snap.Online {
		a.mu.Lock()
		a.itemCount = 0
		a.mu.Unlock()
		return
	}

	var count int
	switch nav {
	case "overview":
		count = a.populateOverviewRows(snap.Days, q)
	case "apps":
		count = a.populateAppRows(snap.Apps, q)
	case "domains":
		count = a.populateDomainRows(snap.Domains, q)
	case "browser":
		count = a.populateBrowserRows(snap.Browser, q)
	case "sessions":
		count = a.populateSessionRows(snap.Sessions, q)
	}

	a.mu.Lock()
	a.itemCount = count
	a.mu.Unlock()
}

func (a *explorerWindow) populateOverviewRows(days []DailyItem, q string) int {
	row := 0
	for _, d := range days {
		if !matchesSearch(q, d.Date, d.TopProcess) {
			continue
		}
		topApp := d.TopProcess
		if topApp == "" {
			topApp = "-"
		}
		a.addListRow(row, []string{
			d.Date,
			FormatDuration(d.ActiveSeconds),
			FormatDuration(d.IdleSeconds),
			topApp,
			strconv.FormatInt(d.BrowserEvents, 10),
		})
		row++
	}
	return row
}

func (a *explorerWindow) populateAppRows(items []AppItem, q string) int {
	a.mu.Lock()
	sortBy, sortDesc := a.appSortBy, a.appSortDesc
	a.mu.Unlock()

	apps := make([]AppItem, 0, len(items))
	for _, item := range items {
		label := displayAppName(item.AppName, item.ProcessName)
		if matchesSearch(q, label, item.ProcessName, item.LastWindowTitle, FormatLocalTime(item.LastUsed)) {
			apps = append(apps, item)
		}
	}

	sort.SliceStable(apps, func(i, j int) bool {
		var less bool
		switch sortBy {
		case "date":
			less = apps[i].LastUsed < apps[j].LastUsed
		case "name":
			ni := strings.ToLower(displayAppName(apps[i].AppName, apps[i].ProcessName))
			nj := strings.ToLower(displayAppName(apps[j].AppName, apps[j].ProcessName))
			less = ni < nj
		case "sessions":
			less = apps[i].SessionCount < apps[j].SessionCount
		default:
			less = apps[i].TotalSeconds < apps[j].TotalSeconds
		}
		if sortDesc {
			return !less
		}
		return less
	})

	for row, item := range apps {
		a.addListRow(row, []string{
			displayAppName(item.AppName, item.ProcessName),
			FormatDuration(item.TotalSeconds),
			fmt.Sprintf("%.1f%%", item.Percentage),
			strconv.FormatInt(item.SessionCount, 10),
			FormatLocalTime(item.LastUsed),
			item.LastWindowTitle,
		})
	}
	return len(apps)
}

func (a *explorerWindow) populateDomainRows(domains []DomainItem, q string) int {
	row := 0
	for _, item := range domains {
		if !matchesSearch(q, item.Domain) {
			continue
		}
		a.addListRow(row, []string{
			item.Domain,
			FormatDuration(item.TotalSeconds),
			strconv.FormatInt(item.VisitCount, 10),
		})
		row++
	}
	return row
}

func (a *explorerWindow) populateBrowserRows(events []BrowserItem, q string) int {
	row := 0
	for _, ev := range events {
		ts := FormatLocalTime(ev.Timestamp)
		if !matchesSearch(q, ts, ev.Browser, ev.PageTitle, ev.URL, ev.Domain) {
			continue
		}
		mode := "Normal"
		if ev.IsIncognito {
			mode = "Private"
		}
		a.addListRow(row, []string{ts, ev.Browser, ev.PageTitle, ev.URL, mode})
		row++
	}
	return row
}

func (a *explorerWindow) populateSessionRows(sessions []SessionItem, q string) int {
	row := 0
	for _, sess := range sessions {
		ts := FormatLocalTime(sess.StartTime)
		appLabel := displayAppName(sess.AppName, sess.ProcessName)
		if sess.IsIdle {
			appLabel = "(Idle)"
		}
		if !matchesSearch(q, ts, appLabel, sess.ProcessName, sess.WindowTitle, sess.Domain) {
			continue
		}
		a.addListRow(row, []string{
			ts,
			FormatDuration(sess.DurationSeconds),
			appLabel,
			sess.WindowTitle,
			sess.Domain,
		})
		row++
	}
	return row
}

func (a *explorerWindow) handleClick(id string) {
	if target, ok := strings.CutPrefix(id, "nav:"); ok {
		a.mu.Lock()
		changed := a.activeNav != target
		a.activeNav = target
		a.mu.Unlock()
		if changed {
			a.layoutChildren()
			a.populateListView()
			procInvalidateRect.Call(a.hwnd, 0, 0)
		}
		return
	}

	switch id {
	case "cmd:refresh":
		a.refreshAsync()
	case "cmd:days1":
		a.setRangeDays(1)
	case "cmd:days7":
		a.setRangeDays(7)
	case "cmd:days30":
		a.setRangeDays(30)
	case "cmd:calendar":
		a.toggleCalendarPopup(a.calBtnRect)
	}
}

func (a *explorerWindow) setSelectedDate(dateStr string) {
	a.mu.Lock()
	a.selectedDate = dateStr
	a.mu.Unlock()
	procInvalidateRect.Call(a.hwnd, 0, 0)
	a.refreshAsync()
}

func (a *explorerWindow) clearSelectedDate() {
	a.mu.Lock()
	if a.selectedDate == "" {
		a.mu.Unlock()
		return
	}
	a.selectedDate = ""
	a.mu.Unlock()
	procInvalidateRect.Call(a.hwnd, 0, 0)
	a.refreshAsync()
}

func (a *explorerWindow) setAppSort(col string) {
	a.mu.Lock()
	if a.appSortBy == col {
		a.appSortDesc = !a.appSortDesc
	} else {
		a.appSortBy = col
		a.appSortDesc = col != "name"
	}
	a.mu.Unlock()
	a.renderedNav = ""
	a.populateListView()
	procInvalidateRect.Call(a.hwnd, 0, 0)
}

func (a *explorerWindow) setRangeDays(d int) {
	a.mu.Lock()
	if a.rangeDays == d && a.selectedDate == "" {
		a.mu.Unlock()
		return
	}
	a.rangeDays = d
	a.selectedDate = ""
	a.mu.Unlock()
	procInvalidateRect.Call(a.hwnd, 0, 0)
	a.refreshAsync()
}

func (a *explorerWindow) hitIDAt(x, y int32) string {
	for _, hb := range a.hitBoxes {
		if hb.rect.contains(x, y) {
			return hb.id
		}
	}
	return ""
}

func explorerWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	app := activeWin
	if app == nil {
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}

	switch msg {
	case wmEraseBkgnd:
		return 1

	case wmGetMinMaxInfo:
		if lParam != 0 {
			mmi := (*minMaxInfo)(unsafe.Pointer(lParam))
			mmi.PtMinTrackSize.X = app.s(760)
			mmi.PtMinTrackSize.Y = app.s(460)
		}
		return 0

	case wmSize:
		app.layoutChildren()
		procInvalidateRect.Call(hwnd, 0, 0)
		return 0

	case wmCtlColorEdit:
		if lParam == app.searchEdit {
			procSetTextColor.Call(wParam, colText)
			procSetBkColor.Call(wParam, colWhite)
			return app.whiteBrush
		}

	case wmNotify:
		if lParam != 0 {
			hdr := (*nmHdr)(unsafe.Pointer(lParam))
			if hdr.HWndFrom == app.listView && hdr.Code == lvnColumnClick {
				nmlv := (*nmListView)(unsafe.Pointer(lParam))
				app.mu.Lock()
				isApps := app.activeNav == "apps"
				app.mu.Unlock()
				if isApps {
					switch nmlv.ISubItem {
					case 0:
						app.setAppSort("name")
					case 1, 2:
						app.setAppSort("time")
					case 3:
						app.setAppSort("sessions")
					case 4:
						app.setAppSort("date")
					}
				}
				return 0
			}
		}

	case wmCommand:
		ctrlID := uint16(wParam & 0xFFFF)
		notif := uint16((wParam >> 16) & 0xFFFF)
		if ctrlID == idSearchEdit && notif == enChange {
			q := app.readSearchBox()
			app.mu.Lock()
			app.searchText = q
			app.mu.Unlock()
			app.populateListView()
			procInvalidateRect.Call(hwnd, 0, 0)
			procSetTimer.Call(hwnd, timerIDSearch, 350, 0)
			return 0
		}

	case wmAppRefresh:
		app.populateListView()
		procInvalidateRect.Call(hwnd, 0, 0)
		return 0

	case wmTimer:
		switch wParam {
		case timerIDAutoRefresh:
			app.refreshAsync()
		case timerIDSearch:
			procKillTimer.Call(hwnd, timerIDSearch)
			app.refreshAsync()
		}
		return 0

	case wmMouseMove:
		if hit := app.hitIDAt(lParamCoords(lParam)); hit != app.hoverID {
			app.hoverID = hit
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case wmSetCursor:
		if (lParam & 0xFFFF) == 1 {
			if app.hoverID != "" {
				procSetCursor.Call(app.curHand)
			} else {
				procSetCursor.Call(app.curArrow)
			}
			return 1
		}

	case wmLButtonUp:
		if hit := app.hitIDAt(lParamCoords(lParam)); hit != "" {
			app.handleClick(hit)
		}
		return 0

	case wmPaint:
		app.paint()
		return 0

	case wmDestroy:
		app.cleanup()
		procPostQuitMessage.Call(0)
		return 0
	}

	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func (a *explorerWindow) fillBox(hdc uintptr, rc winRect, col uintptr) {
	b, _, _ := procCreateSolidBrush.Call(col)
	procFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), b)
	procDeleteObject.Call(b)
}

func (a *explorerWindow) drawBorderBox(hdc uintptr, rc winRect, radius int32, fillCol, borderCol uintptr) {
	brush, _, _ := procCreateSolidBrush.Call(fillCol)
	pen, _, _ := procCreatePen.Call(psSolid, 1, borderCol)
	oldB, _, _ := procSelectObject.Call(hdc, brush)
	oldP, _, _ := procSelectObject.Call(hdc, pen)
	if radius > 0 {
		procRoundRect.Call(hdc, uintptr(rc.Left), uintptr(rc.Top), uintptr(rc.Right), uintptr(rc.Bottom), uintptr(radius), uintptr(radius))
	} else {
		procRectangle.Call(hdc, uintptr(rc.Left), uintptr(rc.Top), uintptr(rc.Right), uintptr(rc.Bottom))
	}
	procSelectObject.Call(hdc, oldB)
	procSelectObject.Call(hdc, oldP)
	procDeleteObject.Call(brush)
	procDeleteObject.Call(pen)
}

func (a *explorerWindow) drawLine(hdc uintptr, x1, y1, x2, y2 int32, col uintptr) {
	pen, _, _ := procCreatePen.Call(psSolid, 1, col)
	oldP, _, _ := procSelectObject.Call(hdc, pen)
	procMoveToEx.Call(hdc, uintptr(x1), uintptr(y1), 0)
	procLineTo.Call(hdc, uintptr(x2), uintptr(y2))
	procSelectObject.Call(hdc, oldP)
	procDeleteObject.Call(pen)
}

func (a *explorerWindow) drawText(hdc uintptr, text string, rc winRect, font, col uintptr, flags uint32) {
	u, _ := windows.UTF16FromString(strings.ReplaceAll(text, "\x00", ""))
	if len(u) <= 1 {
		return
	}
	oldF, _, _ := procSelectObject.Call(hdc, font)
	procSetTextColor.Call(hdc, col)
	procSetBkMode.Call(hdc, transparentBk)
	procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&rc)), uintptr(flags))
	procSelectObject.Call(hdc, oldF)
}

func (a *explorerWindow) drawEllipse(hdc uintptr, rc winRect, fillCol, borderCol uintptr, hollow bool) {
	var brush uintptr
	if hollow {
		brush, _, _ = procGetStockObject.Call(nullBrushStock)
	} else {
		brush, _, _ = procCreateSolidBrush.Call(fillCol)
	}
	pen, _, _ := procCreatePen.Call(psSolid, 1, borderCol)
	oldB, _, _ := procSelectObject.Call(hdc, brush)
	oldP, _, _ := procSelectObject.Call(hdc, pen)
	procEllipse.Call(hdc, uintptr(rc.Left), uintptr(rc.Top), uintptr(rc.Right), uintptr(rc.Bottom))
	procSelectObject.Call(hdc, oldB)
	procSelectObject.Call(hdc, oldP)
	if !hollow {
		procDeleteObject.Call(brush)
	}
	procDeleteObject.Call(pen)
}

func (a *explorerWindow) drawNavIcon(hdc uintptr, navID string, x, y int32) {
	switch navID {
	case "overview":
		a.drawBorderBox(hdc, winRect{x + a.s(1), y + a.s(7), x + a.s(5), y + a.s(13)}, a.s(1), colIconBlueLt, colAccentBlue)
		a.drawBorderBox(hdc, winRect{x + a.s(6), y + a.s(2), x + a.s(10), y + a.s(13)}, a.s(1), colAccentBlue, colAccentBlue)
		a.drawBorderBox(hdc, winRect{x + a.s(11), y + a.s(5), x + a.s(15), y + a.s(13)}, a.s(1), colIconBlueLt, colAccentBlue)
		a.drawLine(hdc, x, y+a.s(13), x+a.s(15), y+a.s(13), colAccentBlue)

	case "apps":
		a.drawBorderBox(hdc, winRect{x + a.s(1), y + a.s(1), x + a.s(7), y + a.s(7)}, a.s(2), colIconIndLt, colIconIndigo)
		a.drawBorderBox(hdc, winRect{x + a.s(9), y + a.s(1), x + a.s(15), y + a.s(7)}, a.s(2), colIconIndigo, colIconIndigo)
		a.drawBorderBox(hdc, winRect{x + a.s(1), y + a.s(8), x + a.s(7), y + a.s(14)}, a.s(2), colIconIndLt, colIconIndigo)
		a.drawBorderBox(hdc, winRect{x + a.s(9), y + a.s(8), x + a.s(15), y + a.s(14)}, a.s(2), colIconIndLt, colIconIndigo)

	case "domains":
		a.drawEllipse(hdc, winRect{x + a.s(1), y, x + a.s(15), y + a.s(14)}, colIconGlbLt, colIconGlobe, false)
		a.drawEllipse(hdc, winRect{x + a.s(5), y, x + a.s(11), y + a.s(14)}, 0, colIconGlobe, true)
		a.drawLine(hdc, x+a.s(1), y+a.s(7), x+a.s(14), y+a.s(7), colIconGlobe)

	case "browser":
		a.drawEllipse(hdc, winRect{x + a.s(1), y, x + a.s(15), y + a.s(14)}, colIconHistLt, colIconHist, false)
		cx, cy := x+a.s(8), y+a.s(7)
		a.drawLine(hdc, cx, cy, cx, y+a.s(3), colIconHist)
		a.drawLine(hdc, cx, cy, cx+a.s(3), cy+a.s(2), colIconHist)

	case "sessions":
		for i, barW := range []int32{15, 13, 15} {
			dy := int32(i) * a.s(5)
			a.drawBorderBox(hdc, winRect{x + a.s(1), y + a.s(1) + dy, x + a.s(4), y + a.s(4) + dy}, a.s(1), colIconSess, colIconSess)
			a.drawBorderBox(hdc, winRect{x + a.s(6), y + a.s(2) + dy, x + a.s(barW), y + a.s(4) + dy}, a.s(1), colIconSessLt, colIconSess)
		}

	default:
		a.drawBorderBox(hdc, winRect{x + a.s(1), y + a.s(1), x + a.s(14), y + a.s(13)}, a.s(2), colSelFill, colAccentBlue)
	}
}

func (a *explorerWindow) drawToolbarBtn(hdc uintptr, id, label string, x, y, w, h int32, active bool) int32 {
	rc := winRect{x, y, x + w, y + h}
	a.hitBoxes = append(a.hitBoxes, uiHitBox{id: id, rect: rc})

	if active {
		a.drawBorderBox(hdc, rc, a.s(4), colSelFill, colAccentBlue)
	} else if a.hoverID == id {
		a.drawBorderBox(hdc, rc, a.s(4), colHoverFill, colBorder)
	}
	font, col := a.fontUI, colText
	if active {
		font, col = a.fontUIBold, colAccentBlue
	}
	a.drawText(hdc, label, rc, font, col, dtCenter|dtVCenter|dtSingleLine)
	return x + w + a.s(4)
}

func (a *explorerWindow) activeNavLabel(id string) string {
	for _, n := range navEntries {
		if n.id == id {
			return n.label
		}
	}
	return "Overview"
}

func (a *explorerWindow) paint() {
	var ps paintStruct
	hdc, _, _ := procBeginPaint.Call(a.hwnd, uintptr(unsafe.Pointer(&ps)))
	if hdc == 0 {
		return
	}
	defer procEndPaint.Call(a.hwnd, uintptr(unsafe.Pointer(&ps)))

	var rc winRect
	procGetClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&rc)))
	w := rc.Right - rc.Left
	h := rc.Bottom - rc.Top
	if w <= 0 || h <= 0 {
		return
	}

	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	memBmp, _, _ := procCreateCompatibleBitmap.Call(hdc, uintptr(w), uintptr(h))
	oldBmp, _, _ := procSelectObject.Call(memDC, memBmp)
	defer func() {
		procSelectObject.Call(memDC, oldBmp)
		procDeleteObject.Call(memBmp)
		procDeleteDC.Call(memDC)
	}()

	a.fillBox(memDC, rc, colWhite)

	a.mu.Lock()
	nav := a.activeNav
	days := a.rangeDays
	selDate := a.selectedDate
	snap := a.snap
	count := a.itemCount
	a.mu.Unlock()

	a.hitBoxes = nil

	cmdH := a.cmdBarH()
	addrH := a.addrBarH()
	statH := a.statusBarH()
	navW := a.navPaneW()
	bodyTop := cmdH + addrH
	bodyBot := h - statH

	a.paintCommandBar(memDC, w, cmdH, days, selDate, snap)
	a.paintAddressBar(memDC, w, cmdH, addrH, nav, selDate)
	a.paintNavPane(memDC, navW, bodyTop, bodyBot, nav)
	if nav == "overview" {
		a.paintOverviewSummary(memDC, navW, w, bodyTop, snap)
	}
	a.paintStatusBar(memDC, w, bodyBot, h, count, snap)

	procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, srcCopy)
}

func (a *explorerWindow) paintCommandBar(hdc uintptr, w, cmdH int32, days int, selDate string, snap *ExplorerSnapshot) {
	a.fillBox(hdc, winRect{0, 0, w, cmdH}, colChromeBg)
	a.drawLine(hdc, 0, cmdH-1, w, cmdH-1, colBorder)

	bx := a.s(10)
	by := a.s(6)
	bh := cmdH - a.s(12)
	bx = a.drawToolbarBtn(hdc, "cmd:refresh", "Refresh", bx, by, a.s(70), bh, false)
	a.drawLine(hdc, bx+a.s(2), by+a.s(3), bx+a.s(2), by+bh-a.s(3), colBorder)
	bx += a.s(10)

	bx = a.drawToolbarBtn(hdc, "cmd:days1", "Today", bx, by, a.s(58), bh, selDate == "" && days == 1)
	bx = a.drawToolbarBtn(hdc, "cmd:days7", "7 Days", bx, by, a.s(62), bh, selDate == "" && days == 7)
	bx = a.drawToolbarBtn(hdc, "cmd:days30", "30 Days", bx, by, a.s(68), bh, selDate == "" && days == 30)

	a.drawLine(hdc, bx+a.s(2), by+a.s(3), bx+a.s(2), by+bh-a.s(3), colBorder)
	bx += a.s(10)

	calLbl, calW := "Pick Date", a.s(84)
	if selDate != "" {
		calLbl, calW = selDate, a.s(96)
	}
	a.calBtnRect = winRect{bx, by, bx + calW, by + bh}
	a.drawToolbarBtn(hdc, "cmd:calendar", calLbl, bx, by, calW, bh, selDate != "")

	pillText, pillFg, pillBg := "Offline", colRed, colRedBg
	if snap != nil && snap.Online {
		if snap.Paused {
			pillText, pillFg, pillBg = "Paused", colAmber, colAmberBg
		} else {
			pillText, pillFg, pillBg = "Active", colGreen, colGreenBg
		}
	}
	pillW := a.s(72)
	pillRc := winRect{w - pillW - a.s(12), a.s(9), w - a.s(12), cmdH - a.s(9)}
	a.drawBorderBox(hdc, pillRc, a.s(10), pillBg, pillBg)
	a.drawText(hdc, pillText, pillRc, a.fontSmall, pillFg, dtCenter|dtVCenter|dtSingleLine)
}

func (a *explorerWindow) paintAddressBar(hdc uintptr, w, addrTop, addrH int32, nav, selDate string) {
	a.fillBox(hdc, winRect{0, addrTop, w, addrTop + addrH}, colWhite)
	a.drawLine(hdc, 0, addrTop+addrH-1, w, addrTop+addrH-1, colBorder)

	searchW := a.searchBoxW()
	addrRc := winRect{a.s(12), addrTop + a.s(5), w - searchW - a.s(22), addrTop + addrH - a.s(5)}
	a.drawBorderBox(hdc, addrRc, a.s(4), colWhite, colInputBord)
	a.drawNavIcon(hdc, nav, addrRc.Left+a.s(8), addrRc.Top+a.s(6))

	crumb := fmt.Sprintf("ScreenLog   >   %s", a.activeNavLabel(nav))
	if selDate != "" {
		crumb = fmt.Sprintf("ScreenLog   >   %s   (%s)", a.activeNavLabel(nav), selDate)
	}
	a.drawText(hdc, crumb, winRect{addrRc.Left + a.s(30), addrRc.Top, addrRc.Right - a.s(8), addrRc.Bottom}, a.fontUI, colText, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

	searchRc := winRect{w - searchW - a.s(12), addrTop + a.s(5), w - a.s(12), addrTop + addrH - a.s(5)}
	a.drawBorderBox(hdc, searchRc, a.s(4), colWhite, colInputBord)
}

func (a *explorerWindow) paintNavPane(hdc uintptr, navW, bodyTop, bodyBot int32, nav string) {
	a.fillBox(hdc, winRect{0, bodyTop, navW, bodyBot}, colChromeBg)
	a.drawLine(hdc, navW, bodyTop, navW, bodyBot, colBorder)

	ny := bodyTop + a.s(10)
	rowH := a.s(30)
	for _, entry := range navEntries {
		itemRc := winRect{a.s(6), ny, navW - a.s(6), ny + rowH}
		hitID := "nav:" + entry.id
		a.hitBoxes = append(a.hitBoxes, uiHitBox{id: hitID, rect: itemRc})

		isActive := nav == entry.id
		if isActive {
			a.drawBorderBox(hdc, itemRc, a.s(4), colSelFill, colSelFill)
			a.fillBox(hdc, winRect{itemRc.Left, itemRc.Top + a.s(6), itemRc.Left + a.s(3), itemRc.Bottom - a.s(6)}, colAccentBlue)
		} else if a.hoverID == hitID {
			a.drawBorderBox(hdc, itemRc, a.s(4), colHoverFill, colHoverFill)
		}

		a.drawNavIcon(hdc, entry.id, itemRc.Left+a.s(10), itemRc.Top+a.s(8))
		f := a.fontUI
		if isActive {
			f = a.fontUIBold
		}
		a.drawText(hdc, entry.label, winRect{itemRc.Left + a.s(32), itemRc.Top, itemRc.Right - a.s(8), itemRc.Bottom}, f, colText, dtLeft|dtVCenter|dtSingleLine)
		ny += rowH + a.s(2)
	}
}

func (a *explorerWindow) paintOverviewSummary(hdc uintptr, navW, w, bodyTop int32, snap *ExplorerSnapshot) {
	sumH := a.summaryH()
	a.fillBox(hdc, winRect{navW + 1, bodyTop, w, bodyTop + sumH}, colSummaryBg)
	a.drawLine(hdc, navW+1, bodyTop+sumH-1, w, bodyTop+sumH-1, colBorder)

	activeStr, idleStr, nowStr, recStr := "-", "-", "Waiting for daemon...", "-"
	if snap != nil && snap.Online {
		activeStr = FormatDuration(snap.ActiveSeconds)
		idleStr = FormatDuration(snap.IdleSeconds)
		if curName := displayAppName(snap.CurrentApp, snap.CurrentProcess); curName != "" {
			nowStr = curName
			if snap.CurrentTitle != "" {
				nowStr += " - " + snap.CurrentTitle
			}
		} else {
			nowStr = "Idle"
		}
		recStr = fmt.Sprintf("%d sessions / %d tabs", snap.SessionCount, snap.BrowserCount)
	}

	colW := (w - (navW + 1)) / 4
	metrics := [][2]string{
		{"Active Time", activeStr},
		{"Idle Time", idleStr},
		{"Now Tracking", nowStr},
		{"30-Day Database", recStr},
	}
	for i, m := range metrics {
		cx := navW + 1 + int32(i)*colW
		if i > 0 {
			a.drawLine(hdc, cx, bodyTop+a.s(12), cx, bodyTop+sumH-a.s(12), colBorder)
		}
		a.drawText(hdc, m[0], winRect{cx + a.s(14), bodyTop + a.s(10), cx + colW - a.s(10), bodyTop + a.s(26)}, a.fontSmall, colMuted, dtLeft|dtSingleLine)
		valFont, valCol := a.fontKPI, colText
		if i == 0 {
			valCol = colAccentBlue
		} else if i >= 2 {
			valFont = a.fontUIBold
		}
		a.drawText(hdc, m[1], winRect{cx + a.s(14), bodyTop + a.s(28), cx + colW - a.s(10), bodyTop + sumH - a.s(8)}, valFont, valCol, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)
	}
}

func (a *explorerWindow) paintStatusBar(hdc uintptr, w, bodyBot, h int32, count int, snap *ExplorerSnapshot) {
	a.fillBox(hdc, winRect{0, bodyBot, w, h}, colChromeBg)
	a.drawLine(hdc, 0, bodyBot, w, bodyBot, colBorder)

	leftStat := fmt.Sprintf("%d items", count)
	if count == 1 {
		leftStat = "1 item"
	}
	if snap != nil && snap.Online {
		leftStat += fmt.Sprintf("   |   Active: %s   |   Idle: %s", FormatDuration(snap.ActiveSeconds), FormatDuration(snap.IdleSeconds))
	} else {
		leftStat += "   |   Offline"
	}
	a.drawText(hdc, leftStat, winRect{a.s(12), bodyBot, w - a.s(190), h}, a.fontSmall, colMuted, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

	rightStat := TimezoneLabel(time.Now())
	if snap != nil && snap.Online {
		rightStat = "Updated " + snap.UpdatedAt.Format("15:04:05") + " (" + TimezoneLabel(snap.UpdatedAt) + ")"
	}
	a.drawText(hdc, rightStat, winRect{w - a.s(215), bodyBot, w - a.s(12), h}, a.fontSmall, colMuted, dtRight|dtVCenter|dtSingleLine)
}
