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

	esAutoHScroll = 0x0080
	enChange      = 0x0300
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
	wmCtlColorEdit  = 0x0133
	wmMouseMove     = 0x0200
	wmLButtonUp     = 0x0202
	wmAppRefresh    = 0x8001

	swShow    = 5
	swRestore = 9

	smCXScreen = 0
	smCYScreen = 1

	idcArrow = 32512
	idcHand  = 32649

	transparentBk    = 1
	nullBrushStock   = 5 // NULL_BRUSH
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
)

func rgb(r, g, b byte) uintptr {
	return uintptr(uint32(r) | uint32(g)<<8 | uint32(b)<<16)
}

// Windows File Explorer light-theme color palette.
var (
	colWhite      = rgb(255, 255, 255) // #FFFFFF details & address bar
	colChromeBg   = rgb(243, 243, 243) // #F3F3F3 command bar, nav pane, status bar
	colSummaryBg  = rgb(250, 250, 250) // #FAFAFA overview strip
	colBorder     = rgb(225, 225, 225) // #E1E1E1 subtle dividers
	colInputBord  = rgb(204, 204, 204) // #CCCCCC address/search border
	colText       = rgb(26, 26, 26)    // #1A1A1A primary text
	colMuted      = rgb(96, 96, 96)    // #606060 secondary text
	colSelFill    = rgb(204, 232, 255) // #CCE8FF explorer selected item
	colHoverFill  = rgb(229, 243, 255) // #E5F3FF explorer hover item
	colAccentBlue = rgb(0, 120, 212)   // #0078D4 Windows blue accent
	colIconBlueLt = rgb(147, 197, 253) // #93C5FD soft blue bar fill
	colIconIndigo = rgb(59, 91, 219)   // #3B5BDB apps grid icon
	colIconIndLt  = rgb(219, 228, 255) // #DBE4FF apps grid fill
	colIconGlobe  = rgb(2, 132, 199)   // #0284C7 web globe outline
	colIconGlbLt  = rgb(224, 242, 254) // #E0F2FE web globe fill
	colIconHist   = rgb(180, 83, 9)    // #B45309 history clock outline
	colIconHistLt = rgb(254, 243, 199) // #FEF3C7 history clock fill
	colIconSess   = rgb(16, 124, 16)   // #107C10 sessions list accent
	colIconSessLt = rgb(134, 239, 172) // #86EFAC sessions list soft bar
	colGreen      = rgb(16, 124, 16)   // Fluent green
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

	fontUI       uintptr
	fontUIBold   uintptr
	fontSmall    uintptr
	fontHeader   uintptr
	fontKPI      uintptr
	whiteBrush   uintptr

	curArrow uintptr
	curHand  uintptr

	mu           sync.Mutex
	activeNav    string
	rangeDays    int
	selectedDate string // "" for rolling range, or "YYYY-MM-DD" (local time) for a specific day
	appSortBy    string // "time", "date", "name", "sessions"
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

const explorerClassName = "ScreenLogExplorerGUI"

// Run opens the local-only Windows File Explorer-style ScreenLog desktop GUI (no password required).
func Run(bindAddr string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	procSetProcessDPIAware.Call()

	icc := initCommonControlsEx{
		DwSize: uint32(unsafe.Sizeof(initCommonControlsEx{})),
		DwICC:  0x00000001, // ICC_LISTVIEW_CLASSES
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
	w := int32(1040)
	h := int32(650)
	screenW, _, _ := procGetSystemMetrics.Call(smCXScreen)
	screenH, _, _ := procGetSystemMetrics.Call(smCYScreen)
	x := (int32(screenW) - w) / 2
	y := (int32(screenH) - h) / 2
	if x < 20 {
		x = 20
	}
	if y < 20 {
		y = 20
	}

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
			sw := app.s(1040)
			sh := app.s(650)
			sx := (int32(screenW) - sw) / 2
			sy := (int32(screenH) - sh) / 2
			if sx < 20 {
				sx = 20
			}
			if sy < 20 {
				sy = 20
			}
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

func (a *explorerWindow) makeFont(pt int32, weight int32) uintptr {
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
	a.fontHeader = a.makeFont(10, fwSemiBold)
	a.fontKPI = a.makeFont(13, fwBold)
	a.whiteBrush, _, _ = procCreateSolidBrush.Call(colWhite)

	// Search EDIT box (top-right Explorer search bar)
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

	// Native Windows Explorer Details ListView (SysListView32)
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
		// Activate native Windows Explorer ListView theme (light-blue hover/select, crisp headers)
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
	for _, obj := range []uintptr{
		a.fontUI, a.fontUIBold, a.fontSmall, a.fontHeader, a.fontKPI, a.whiteBrush,
	} {
		if obj != 0 {
			procDeleteObject.Call(obj)
		}
	}
}

// Layout geometry constants (DPI-scaled via a.s).
func (a *explorerWindow) cmdBarH() int32   { return a.s(40) }
func (a *explorerWindow) addrBarH() int32  { return a.s(36) }
func (a *explorerWindow) statusBarH() int32 { return a.s(26) }
func (a *explorerWindow) navPaneW() int32  { return a.s(200) }
func (a *explorerWindow) summaryH() int32  { return a.s(66) }
func (a *explorerWindow) searchBoxW() int32 { return a.s(240) }

func (a *explorerWindow) layoutChildren() {
	var rc winRect
	procGetClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&rc)))
	w := rc.Right - rc.Left
	h := rc.Bottom - rc.Top
	if w <= 0 || h <= 0 {
		return
	}

	topY := a.cmdBarH()
	addrH := a.addrBarH()
	searchW := a.searchBoxW()
	if a.searchEdit != 0 {
		sx := w - searchW - a.s(12) + a.s(10)
		sy := topY + a.s(8)
		sw := searchW - a.s(20)
		sh := addrH - a.s(16)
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
	lvW := w - lvX
	lvH := h - a.statusBarH() - lvY
	if lvW < 50 {
		lvW = 50
	}
	if lvH < 50 {
		lvH = 50
	}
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
	if n > 256 {
		n = 256
	}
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
	days := a.rangeDays
	selDate := a.selectedDate
	search := a.searchText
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
		sortBy := a.appSortBy
		sortDesc := a.appSortDesc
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
	}
	return nil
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

	row := 0
	switch nav {
	case "overview":
		for _, d := range snap.Days {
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
	case "apps":
		a.mu.Lock()
		sortBy := a.appSortBy
		sortDesc := a.appSortDesc
		a.mu.Unlock()

		apps := make([]AppItem, 0, len(snap.Apps))
		for _, item := range snap.Apps {
			label := displayAppName(item.AppName, item.ProcessName)
			if !matchesSearch(q, label, item.ProcessName, item.LastWindowTitle, FormatLocalTime(item.LastUsed)) {
				continue
			}
			apps = append(apps, item)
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
			default: // "time"
				less = apps[i].TotalSeconds < apps[j].TotalSeconds
			}
			if sortDesc {
				return !less
			}
			return less
		})
		for _, item := range apps {
			a.addListRow(row, []string{
				displayAppName(item.AppName, item.ProcessName),
				FormatDuration(item.TotalSeconds),
				fmt.Sprintf("%.1f%%", item.Percentage),
				strconv.FormatInt(item.SessionCount, 10),
				FormatLocalTime(item.LastUsed),
				item.LastWindowTitle,
			})
			row++
		}
	case "domains":
		for _, item := range snap.Domains {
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
	case "browser":
		for _, ev := range snap.Browser {
			ts := FormatLocalTime(ev.Timestamp)
			if !matchesSearch(q, ts, ev.Browser, ev.PageTitle, ev.URL, ev.Domain) {
				continue
			}
			mode := "Normal"
			if ev.IsIncognito {
				mode = "Private"
			}
			a.addListRow(row, []string{
				ts,
				ev.Browser,
				ev.PageTitle,
				ev.URL,
				mode,
			})
			row++
		}
	case "sessions":
		for _, sess := range snap.Sessions {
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
	}

	a.mu.Lock()
	a.itemCount = row
	a.mu.Unlock()
}

func (a *explorerWindow) handleClick(id string) {
	switch {
	case strings.HasPrefix(id, "nav:"):
		target := strings.TrimPrefix(id, "nav:")
		a.mu.Lock()
		changed := a.activeNav != target
		a.activeNav = target
		a.mu.Unlock()
		if changed {
			a.layoutChildren()
			a.populateListView()
			procInvalidateRect.Call(a.hwnd, 0, 0)
		}
	case id == "cmd:refresh":
		a.refreshAsync()
	case id == "cmd:days1":
		a.setRangeDays(1)
	case id == "cmd:days7":
		a.setRangeDays(7)
	case id == "cmd:days30":
		a.setRangeDays(30)
	case id == "cmd:calendar":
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
		a.appSortDesc = (col != "name")
	}
	a.mu.Unlock()
	a.renderedNav = "" // force column header arrow refresh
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
			// Debounce server-side browser search
			procSetTimer.Call(hwnd, timerIDSearch, 350, 0)
			return 0
		}

	case wmAppRefresh:
		app.populateListView()
		procInvalidateRect.Call(hwnd, 0, 0)
		return 0

	case wmTimer:
		if wParam == timerIDAutoRefresh {
			app.refreshAsync()
		} else if wParam == timerIDSearch {
			procKillTimer.Call(hwnd, timerIDSearch)
			app.refreshAsync()
		}
		return 0

	case wmMouseMove:
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		hit := ""
		for _, hb := range app.hitBoxes {
			if x >= hb.rect.Left && x <= hb.rect.Right && y >= hb.rect.Top && y <= hb.rect.Bottom {
				hit = hb.id
				break
			}
		}
		if hit != app.hoverID {
			app.hoverID = hit
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case wmSetCursor:
		if (lParam & 0xFFFF) == 1 { // HTCLIENT
			if app.hoverID != "" {
				procSetCursor.Call(app.curHand)
			} else {
				procSetCursor.Call(app.curArrow)
			}
			return 1
		}

	case wmLButtonUp:
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		for _, hb := range app.hitBoxes {
			if x >= hb.rect.Left && x <= hb.rect.Right && y >= hb.rect.Top && y <= hb.rect.Bottom {
				app.handleClick(hb.id)
				break
			}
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

func (a *explorerWindow) drawText(hdc uintptr, text string, rc winRect, font uintptr, col uintptr, flags uint32) {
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

// drawNavIcon paints a distinct, DPI-scaled vector icon matching each navigation view.
func (a *explorerWindow) drawNavIcon(hdc uintptr, navID string, x, y int32) {
	switch navID {
	case "overview":
		// Bar chart / dashboard icon
		a.drawBorderBox(hdc, winRect{x + a.s(1), y + a.s(7), x + a.s(5), y + a.s(13)}, a.s(1), colIconBlueLt, colAccentBlue)
		a.drawBorderBox(hdc, winRect{x + a.s(6), y + a.s(2), x + a.s(10), y + a.s(13)}, a.s(1), colAccentBlue, colAccentBlue)
		a.drawBorderBox(hdc, winRect{x + a.s(11), y + a.s(5), x + a.s(15), y + a.s(13)}, a.s(1), colIconBlueLt, colAccentBlue)
		a.drawLine(hdc, x, y+a.s(13), x+a.s(15), y+a.s(13), colAccentBlue)

	case "apps":
		// 2x2 application grid icon
		a.drawBorderBox(hdc, winRect{x + a.s(1), y + a.s(1), x + a.s(7), y + a.s(7)}, a.s(2), colIconIndLt, colIconIndigo)
		a.drawBorderBox(hdc, winRect{x + a.s(9), y + a.s(1), x + a.s(15), y + a.s(7)}, a.s(2), colIconIndigo, colIconIndigo)
		a.drawBorderBox(hdc, winRect{x + a.s(1), y + a.s(8), x + a.s(7), y + a.s(14)}, a.s(2), colIconIndLt, colIconIndigo)
		a.drawBorderBox(hdc, winRect{x + a.s(9), y + a.s(8), x + a.s(15), y + a.s(14)}, a.s(2), colIconIndLt, colIconIndigo)

	case "domains":
		// Web globe icon (circle + meridian + equator)
		a.drawEllipse(hdc, winRect{x + a.s(1), y, x + a.s(15), y + a.s(14)}, colIconGlbLt, colIconGlobe, false)
		a.drawEllipse(hdc, winRect{x + a.s(5), y, x + a.s(11), y + a.s(14)}, 0, colIconGlobe, true)
		a.drawLine(hdc, x+a.s(1), y+a.s(7), x+a.s(14), y+a.s(7), colIconGlobe)

	case "browser":
		// History clock icon (circle + hands)
		a.drawEllipse(hdc, winRect{x + a.s(1), y, x + a.s(15), y + a.s(14)}, colIconHistLt, colIconHist, false)
		cx := x + a.s(8)
		cy := y + a.s(7)
		a.drawLine(hdc, cx, cy, cx, y+a.s(3), colIconHist)
		a.drawLine(hdc, cx, cy, cx+a.s(3), cy+a.s(2), colIconHist)

	case "sessions":
		// Chronological activity list / timeline icon
		a.drawBorderBox(hdc, winRect{x + a.s(1), y + a.s(1), x + a.s(4), y + a.s(4)}, a.s(1), colIconSess, colIconSess)
		a.drawBorderBox(hdc, winRect{x + a.s(6), y + a.s(2), x + a.s(15), y + a.s(4)}, a.s(1), colIconSessLt, colIconSess)

		a.drawBorderBox(hdc, winRect{x + a.s(1), y + a.s(6), x + a.s(4), y + a.s(9)}, a.s(1), colIconSess, colIconSess)
		a.drawBorderBox(hdc, winRect{x + a.s(6), y + a.s(7), x + a.s(13), y + a.s(9)}, a.s(1), colIconSessLt, colIconSess)

		a.drawBorderBox(hdc, winRect{x + a.s(1), y + a.s(11), x + a.s(4), y + a.s(14)}, a.s(1), colIconSess, colIconSess)
		a.drawBorderBox(hdc, winRect{x + a.s(6), y + a.s(12), x + a.s(15), y + a.s(14)}, a.s(1), colIconSessLt, colIconSess)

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
	font := a.fontUI
	col := colText
	if active {
		font = a.fontUIBold
		col = colAccentBlue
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

	// 1. TOP COMMAND BAR (Windows Explorer Ribbon / Toolbar)
	a.fillBox(memDC, winRect{0, 0, w, cmdH}, colChromeBg)
	a.drawLine(memDC, 0, cmdH-1, w, cmdH-1, colBorder)

	bx := a.s(10)
	by := a.s(6)
	bh := cmdH - a.s(12)
	bx = a.drawToolbarBtn(memDC, "cmd:refresh", "Refresh", bx, by, a.s(70), bh, false)
	a.drawLine(memDC, bx+a.s(2), by+a.s(3), bx+a.s(2), by+bh-a.s(3), colBorder)
	bx += a.s(10)

	bx = a.drawToolbarBtn(memDC, "cmd:days1", "Today", bx, by, a.s(58), bh, selDate == "" && days == 1)
	bx = a.drawToolbarBtn(memDC, "cmd:days7", "7 Days", bx, by, a.s(62), bh, selDate == "" && days == 7)
	bx = a.drawToolbarBtn(memDC, "cmd:days30", "30 Days", bx, by, a.s(68), bh, selDate == "" && days == 30)

	a.drawLine(memDC, bx+a.s(2), by+a.s(3), bx+a.s(2), by+bh-a.s(3), colBorder)
	bx += a.s(10)

	calLbl := "Pick Date"
	calW := a.s(84)
	if selDate != "" {
		calLbl = selDate
		calW = a.s(96)
	}
	a.calBtnRect = winRect{bx, by, bx + calW, by + bh}
	a.drawToolbarBtn(memDC, "cmd:calendar", calLbl, bx, by, calW, bh, selDate != "")

	// Right-side live status pill
	pillText := "Offline"
	pillFg := colRed
	pillBg := colRedBg
	if snap != nil && snap.Online {
		if snap.Paused {
			pillText = "Paused"
			pillFg = colAmber
			pillBg = colAmberBg
		} else {
			pillText = "Active"
			pillFg = colGreen
			pillBg = colGreenBg
		}
	}
	pillW := a.s(72)
	pillRc := winRect{w - pillW - a.s(12), a.s(9), w - a.s(12), cmdH - a.s(9)}
	a.drawBorderBox(memDC, pillRc, a.s(10), pillBg, pillBg)
	a.drawText(memDC, pillText, pillRc, a.fontSmall, pillFg, dtCenter|dtVCenter|dtSingleLine)

	// 2. ADDRESS BREADCRUMB BAR & SEARCH BOX
	addrTop := cmdH
	a.fillBox(memDC, winRect{0, addrTop, w, addrTop + addrH}, colWhite)
	a.drawLine(memDC, 0, addrTop+addrH-1, w, addrTop+addrH-1, colBorder)

	searchW := a.searchBoxW()
	addrRc := winRect{a.s(12), addrTop + a.s(5), w - searchW - a.s(22), addrTop + addrH - a.s(5)}
	a.drawBorderBox(memDC, addrRc, a.s(4), colWhite, colInputBord)
	a.drawNavIcon(memDC, nav, addrRc.Left+a.s(8), addrRc.Top+a.s(6))

	crumb := fmt.Sprintf("ScreenLog   >   %s", a.activeNavLabel(nav))
	if selDate != "" {
		crumb = fmt.Sprintf("ScreenLog   >   %s   (%s)", a.activeNavLabel(nav), selDate)
	}
	a.drawText(memDC, crumb, winRect{addrRc.Left + a.s(30), addrRc.Top, addrRc.Right - a.s(8), addrRc.Bottom}, a.fontUI, colText, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

	searchRc := winRect{w - searchW - a.s(12), addrTop + a.s(5), w - a.s(12), addrTop + addrH - a.s(5)}
	a.drawBorderBox(memDC, searchRc, a.s(4), colWhite, colInputBord)

	// 3. LEFT NAVIGATION PANE (Windows Explorer Sidebar)
	bodyTop := cmdH + addrH
	bodyBot := h - statH
	a.fillBox(memDC, winRect{0, bodyTop, navW, bodyBot}, colChromeBg)
	a.drawLine(memDC, navW, bodyTop, navW, bodyBot, colBorder)

	ny := bodyTop + a.s(10)
	rowH := a.s(30)
	for _, entry := range navEntries {
		itemRc := winRect{a.s(6), ny, navW - a.s(6), ny + rowH}
		hitID := "nav:" + entry.id
		a.hitBoxes = append(a.hitBoxes, uiHitBox{id: hitID, rect: itemRc})

		isActive := nav == entry.id
		if isActive {
			a.drawBorderBox(memDC, itemRc, a.s(4), colSelFill, colSelFill)
			a.fillBox(memDC, winRect{itemRc.Left, itemRc.Top + a.s(6), itemRc.Left + a.s(3), itemRc.Bottom - a.s(6)}, colAccentBlue)
		} else if a.hoverID == hitID {
			a.drawBorderBox(memDC, itemRc, a.s(4), colHoverFill, colHoverFill)
		}

		a.drawNavIcon(memDC, entry.id, itemRc.Left+a.s(10), itemRc.Top+a.s(8))
		f := a.fontUI
		if isActive {
			f = a.fontUIBold
		}
		a.drawText(memDC, entry.label, winRect{itemRc.Left + a.s(32), itemRc.Top, itemRc.Right - a.s(8), itemRc.Bottom}, f, colText, dtLeft|dtVCenter|dtSingleLine)
		ny += rowH + a.s(2)
	}

	// 4. OVERVIEW SUMMARY STRIP (above ListView when Overview is selected)
	if nav == "overview" {
		sumH := a.summaryH()
		sumRc := winRect{navW + 1, bodyTop, w, bodyTop + sumH}
		a.fillBox(memDC, sumRc, colSummaryBg)
		a.drawLine(memDC, navW+1, bodyTop+sumH-1, w, bodyTop+sumH-1, colBorder)

		activeStr, idleStr, nowStr, recStr := "-", "-", "Waiting for daemon...", "-"
		if snap != nil && snap.Online {
			activeStr = FormatDuration(snap.ActiveSeconds)
			idleStr = FormatDuration(snap.IdleSeconds)
			curName := displayAppName(snap.CurrentApp, snap.CurrentProcess)
			if curName != "" {
				nowStr = curName
				if snap.CurrentTitle != "" {
					nowStr += " - " + snap.CurrentTitle
				}
			} else {
				nowStr = "Idle"
			}
			recStr = fmt.Sprintf("%d sessions / %d tabs", snap.SessionCount, snap.BrowserCount)
		}

		availW := w - (navW + 1)
		colW := availW / 4
		metrics := [][2]string{
			{"Active Time", activeStr},
			{"Idle Time", idleStr},
			{"Now Tracking", nowStr},
			{"30-Day Database", recStr},
		}
		for i, m := range metrics {
			cx := navW + 1 + int32(i)*colW
			if i > 0 {
				a.drawLine(memDC, cx, bodyTop+a.s(12), cx, bodyTop+sumH-a.s(12), colBorder)
			}
			a.drawText(memDC, m[0], winRect{cx + a.s(14), bodyTop + a.s(10), cx + colW - a.s(10), bodyTop + a.s(26)}, a.fontSmall, colMuted, dtLeft|dtSingleLine)
			valFont := a.fontKPI
			valCol := colText
			if i == 0 {
				valCol = colAccentBlue
			} else if i >= 2 {
				valFont = a.fontUIBold
			}
			a.drawText(memDC, m[1], winRect{cx + a.s(14), bodyTop + a.s(28), cx + colW - a.s(10), bodyTop + sumH - a.s(8)}, valFont, valCol, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)
		}
	}

	// 5. BOTTOM STATUS BAR (Classic Windows Explorer Footer)
	statRc := winRect{0, bodyBot, w, h}
	a.fillBox(memDC, statRc, colChromeBg)
	a.drawLine(memDC, 0, bodyBot, w, bodyBot, colBorder)

	leftStat := fmt.Sprintf("%d items", count)
	if count == 1 {
		leftStat = "1 item"
	}
	if snap != nil && snap.Online {
		leftStat += fmt.Sprintf("   |   Active: %s   |   Idle: %s", FormatDuration(snap.ActiveSeconds), FormatDuration(snap.IdleSeconds))
	} else {
		leftStat += "   |   Offline"
	}
	a.drawText(memDC, leftStat, winRect{a.s(12), bodyBot, w - a.s(190), h}, a.fontSmall, colMuted, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

	tzLabel := TimezoneLabel(time.Now())
	rightStat := tzLabel
	if snap != nil && snap.Online {
		rightStat = "Updated " + snap.UpdatedAt.Format("15:04:05") + " (" + TimezoneLabel(snap.UpdatedAt) + ")"
	}
	a.drawText(memDC, rightStat, winRect{w - a.s(215), bodyBot, w - a.s(12), h}, a.fontSmall, colMuted, dtRight|dtVCenter|dtSingleLine)

	procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, srcCopy)
}
