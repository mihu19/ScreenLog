//go:build windows

package gui

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")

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
	procSetFocus             = user32.NewProc("SetFocus")
	procGetWindowTextLengthW = user32.NewProc("GetWindowTextLengthW")
	procGetWindowTextW       = user32.NewProc("GetWindowTextW")
	procSetWindowTextW       = user32.NewProc("SetWindowTextW")
	procSetTimer             = user32.NewProc("SetTimer")
	procKillTimer            = user32.NewProc("KillTimer")
	procDrawTextW            = user32.NewProc("DrawTextW")
	procFillRect             = user32.NewProc("FillRect")
	procFindWindowW          = user32.NewProc("FindWindowW")
	procSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	procMoveWindow           = user32.NewProc("MoveWindow")
	procGetModuleHandleW     = kernel32.NewProc("GetModuleHandleW")
	procShellExecuteW        = shell32.NewProc("ShellExecuteW")
	procDwmSetWindowAttr     = dwmapi.NewProc("DwmSetWindowAttribute")

	procCreateCompatibleDC     = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap = gdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject           = gdi32.NewProc("SelectObject")
	procDeleteObject           = gdi32.NewProc("DeleteObject")
	procDeleteDC               = gdi32.NewProc("DeleteDC")
	procBitBlt                 = gdi32.NewProc("BitBlt")
	procCreateSolidBrush       = gdi32.NewProc("CreateSolidBrush")
	procCreatePen              = gdi32.NewProc("CreatePen")
	procRoundRect              = gdi32.NewProc("RoundRect")
	procSetBkMode              = gdi32.NewProc("SetBkMode")
	procSetBkColor             = gdi32.NewProc("SetBkColor")
	procSetTextColor           = gdi32.NewProc("SetTextColor")
	procCreateFontW            = gdi32.NewProc("CreateFontW")
)

const (
	wsOverlapped  = 0x00000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsMinimizeBox = 0x00020000
	wsChild       = 0x40000000
	wsVisible     = 0x10000000
	wsTabStop     = 0x00010000
	wsClipChild   = 0x02000000

	esPassword    = 0x0020
	esAutoHScroll = 0x0080

	wmDestroy      = 0x0002
	wmPaint        = 0x000F
	wmEraseBkgnd   = 0x0014
	wmSetCursor    = 0x0020
	wmSetFont      = 0x0030
	wmKeyDown      = 0x0100
	wmTimer        = 0x0113
	wmCtlColorEdit = 0x0133
	wmMouseMove    = 0x0200
	wmLButtonUp    = 0x0202
	wmAppRefresh   = 0x8001

	vkReturn = 0x0D

	swShow    = 5
	swHide    = 0
	swRestore = 9

	smCXScreen = 0
	smCYScreen = 1

	idcArrow = 32512
	idcHand  = 32649

	transparentBk = 1
	srcCopy       = 0x00CC0020
	psSolid       = 0

	dtLeft        = 0x00000000
	dtCenter      = 0x00000001
	dtRight       = 0x00000002
	dtVCenter     = 0x00000004
	dtSingleLine  = 0x00000020
	dtEndEllipsis = 0x00008000

	cleartypeQuality = 5
	fwNormal         = 400
	fwSemiBold       = 600
	fwBold           = 700

	timerIDAuto = 1
)

func rgb(r, g, b byte) uintptr {
	return uintptr(uint32(r) | uint32(g)<<8 | uint32(b)<<16)
}

var (
	colBg          = rgb(15, 23, 42)   // #0f172a
	colSurface     = rgb(30, 41, 59)   // #1e293b
	colSurfaceHov  = rgb(43, 57, 79)   // #2b394f
	colBorder      = rgb(51, 65, 85)   // #334155
	colText        = rgb(241, 245, 249) // #f1f5f9
	colMuted       = rgb(148, 163, 184) // #94a3b8
	colAccent      = rgb(56, 189, 248) // #38bdf8
	colAccentHover = rgb(100, 206, 250)
	colAccentDark  = rgb(11, 17, 32)   // #0b1120
	colOk          = rgb(34, 197, 94)  // #22c55e
	colOkBg        = rgb(20, 62, 42)
	colWarn        = rgb(245, 158, 11) // #f59e0b
	colWarnBg      = rgb(69, 47, 17)
	colDanger      = rgb(239, 68, 68)  // #ef4444
	colDangerBg    = rgb(69, 26, 30)
	colBarBg       = rgb(15, 23, 42)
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

type uiButton struct {
	id      string
	label   string
	rect    winRect
	bg      uintptr
	hoverBg uintptr
	fg      uintptr
	border  uintptr
}

type appWindow struct {
	client *Client
	hwnd   uintptr
	pwEdit uintptr
	dpi    int32

	fontTitle uintptr
	fontSub   uintptr
	fontKPI   uintptr
	fontLabel uintptr
	fontBody  uintptr
	fontBold  uintptr
	fontSmall uintptr
	editBrush uintptr

	curArrow uintptr
	curHand  uintptr

	mu           sync.Mutex
	unlocked     bool
	daemonOnline bool
	busy         bool
	errMsg       string
	infoMsg      string
	snap         *DashboardSnapshot

	buttons []uiButton
	hoverID string
}

var activeApp *appWindow

const guiClassName = "ScreenLogMinimalGUI"

// Run opens the minimal native Windows GUI for ScreenLog.
func Run(bindAddr string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	procSetProcessDPIAware.Call()

	classPtr, _ := windows.UTF16PtrFromString(guiClassName)
	// Single-instance check: focus existing ScreenLog window if already open.
	if existing, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(classPtr)), 0); existing != 0 {
		procShowWindow.Call(existing, swRestore)
		procSetForegroundWindow.Call(existing)
		return nil
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	curArrow, _, _ := procLoadCursorW.Call(0, idcArrow)
	curHand, _, _ := procLoadCursorW.Call(0, idcHand)

	app := &appWindow{
		client:   NewClient(bindAddr),
		dpi:      96,
		curArrow: curArrow,
		curHand:  curHand,
	}
	activeApp = app

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		style:         0x0003, // CS_HREDRAW | CS_VREDRAW
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     hInst,
		hCursor:       curArrow,
		lpszClassName: classPtr,
	}
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("RegisterClassExW: %w", err)
	}

	titlePtr, _ := windows.UTF16PtrFromString("ScreenLog")
	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsClipChild)

	// Start with 96 DPI size, then adjust if monitor DPI differs.
	w := int32(536)
	h := int32(635)
	screenW, _, _ := procGetSystemMetrics.Call(smCXScreen)
	screenH, _, _ := procGetSystemMetrics.Call(smCYScreen)
	x := (int32(screenW) - w) / 2
	y := (int32(screenH) - h) / 2
	if x < 0 {
		x = 40
	}
	if y < 0 {
		y = 40
	}

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(classPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		style,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW: %w", err)
	}
	app.hwnd = hwnd

	// Enable Windows 10/11 dark title bar (best-effort).
	darkVal := int32(1)
	procDwmSetWindowAttr.Call(hwnd, 20, uintptr(unsafe.Pointer(&darkVal)), 4)
	procDwmSetWindowAttr.Call(hwnd, 19, uintptr(unsafe.Pointer(&darkVal)), 4)

	// Query window DPI and resize cleanly if > 96 DPI.
	if procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 {
			app.dpi = int32(d)
			sw := app.s(536)
			sh := app.s(635)
			sx := (int32(screenW) - sw) / 2
			sy := (int32(screenH) - sh) / 2
			if sx < 0 {
				sx = 20
			}
			if sy < 0 {
				sy = 20
			}
			procMoveWindow.Call(hwnd, uintptr(sx), uintptr(sy), uintptr(sw), uintptr(sh), 0)
		}
	}

	app.initResources(hInst)
	app.layoutPasswordBox()

	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)
	procSetFocus.Call(app.pwEdit)

	// Auto-refresh timer every 5 seconds.
	procSetTimer.Call(hwnd, timerIDAuto, 5000, 0)
	app.checkHealthAsync()

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		// Submit Master Password on Enter key while locked.
		if msg.Message == wmKeyDown && msg.WParam == vkReturn {
			app.mu.Lock()
			locked := !app.unlocked
			app.mu.Unlock()
			if locked {
				app.triggerUnlock()
				continue
			}
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}

	return nil
}

func (a *appWindow) s(px int32) int32 {
	return (px * a.dpi) / 96
}

func (a *appWindow) makeFont(pt int32, weight int32) uintptr {
	face, _ := windows.UTF16PtrFromString("Segoe UI")
	height := -((pt * a.dpi) / 72)
	f, _, _ := procCreateFontW.Call(
		uintptr(height), 0, 0, 0, uintptr(weight),
		0, 0, 0, 0, 0, 0, cleartypeQuality, 0,
		uintptr(unsafe.Pointer(face)),
	)
	return f
}

func (a *appWindow) initResources(hInst uintptr) {
	a.fontTitle = a.makeFont(16, fwBold)
	a.fontSub = a.makeFont(9, fwNormal)
	a.fontKPI = a.makeFont(17, fwBold)
	a.fontLabel = a.makeFont(8, fwSemiBold)
	a.fontBody = a.makeFont(9, fwNormal)
	a.fontBold = a.makeFont(9, fwSemiBold)
	a.fontSmall = a.makeFont(8, fwNormal)
	a.editBrush, _, _ = procCreateSolidBrush.Call(colBg)

	editClass, _ := windows.UTF16PtrFromString("EDIT")
	emptyStr, _ := windows.UTF16PtrFromString("")
	a.pwEdit, _, _ = procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(editClass)),
		uintptr(unsafe.Pointer(emptyStr)),
		wsChild|wsVisible|wsTabStop|esPassword|esAutoHScroll,
		0, 0, 100, 24,
		a.hwnd, 101, hInst, 0,
	)
	if a.pwEdit != 0 {
		procSendMessageW.Call(a.pwEdit, wmSetFont, a.fontBody, 1)
	}
}

func (a *appWindow) cleanup() {
	procKillTimer.Call(a.hwnd, timerIDAuto)
	for _, obj := range []uintptr{
		a.fontTitle, a.fontSub, a.fontKPI, a.fontLabel,
		a.fontBody, a.fontBold, a.fontSmall, a.editBrush,
	} {
		if obj != 0 {
			procDeleteObject.Call(obj)
		}
	}
}

func (a *appWindow) layoutPasswordBox() {
	if a.pwEdit == 0 {
		return
	}
	var rc winRect
	procGetClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&rc)))
	cardW := a.s(360)
	cardX := (rc.Right - cardW) / 2
	cardY := a.s(145)
	procMoveWindow.Call(
		a.pwEdit,
		uintptr(cardX+a.s(30)),
		uintptr(cardY+a.s(110)),
		uintptr(cardW-a.s(60)),
		uintptr(a.s(22)),
		1,
	)
}

func (a *appWindow) getPasswordText() string {
	if a.pwEdit == 0 {
		return ""
	}
	n, _, _ := procGetWindowTextLengthW.Call(a.pwEdit)
	if n == 0 || n > 512 {
		return ""
	}
	buf := make([]uint16, n+1)
	procGetWindowTextW.Call(a.pwEdit, uintptr(unsafe.Pointer(&buf[0])), n+1)
	return syscall.UTF16ToString(buf)
}

func (a *appWindow) clearPasswordText() {
	if a.pwEdit == 0 {
		return
	}
	empty, _ := windows.UTF16PtrFromString("")
	procSetWindowTextW.Call(a.pwEdit, uintptr(unsafe.Pointer(empty)))
}

func (a *appWindow) postRefresh() {
	if a.hwnd != 0 {
		procPostMessageW.Call(a.hwnd, wmAppRefresh, 0, 0)
	}
}

func (a *appWindow) checkHealthAsync() {
	go func() {
		ok := a.client.Health()
		a.mu.Lock()
		a.daemonOnline = ok
		a.mu.Unlock()
		a.postRefresh()
	}()
}

func (a *appWindow) triggerUnlock() {
	a.mu.Lock()
	if a.busy {
		a.mu.Unlock()
		return
	}
	a.busy = true
	a.errMsg = ""
	a.infoMsg = "Verifying..."
	a.mu.Unlock()
	a.postRefresh()

	pw := a.getPasswordText()
	go func() {
		if strings.TrimSpace(pw) == "" {
			a.mu.Lock()
			a.busy = false
			a.infoMsg = ""
			a.errMsg = "Please enter your Master Password."
			a.mu.Unlock()
			a.postRefresh()
			return
		}
		if err := a.client.Login(pw); err != nil {
			a.mu.Lock()
			a.busy = false
			a.infoMsg = ""
			a.errMsg = err.Error()
			a.daemonOnline = a.client.Health()
			a.mu.Unlock()
			a.postRefresh()
			return
		}
		snap, err := a.client.FetchDashboard()
		a.mu.Lock()
		a.busy = false
		a.infoMsg = ""
		if err != nil {
			a.errMsg = err.Error()
		} else {
			a.unlocked = true
			a.daemonOnline = true
			a.snap = snap
			a.errMsg = ""
		}
		a.mu.Unlock()
		a.postRefresh()
	}()
}

func (a *appWindow) fetchDashboardAsync() {
	go func() {
		snap, err := a.client.FetchDashboard()
		a.mu.Lock()
		if err != nil {
			if errors.Is(err, ErrUnauthorized) {
				a.unlocked = false
				a.snap = nil
				a.errMsg = "Session locked. Enter Master Password."
			} else {
				a.daemonOnline = false
				a.errMsg = "Daemon offline"
			}
		} else {
			a.daemonOnline = true
			a.snap = snap
			a.errMsg = ""
		}
		a.mu.Unlock()
		a.postRefresh()
	}()
}

func (a *appWindow) togglePauseAsync() {
	a.mu.Lock()
	if a.busy || a.snap == nil {
		a.mu.Unlock()
		return
	}
	wantPause := !a.snap.Paused
	a.busy = true
	a.mu.Unlock()
	a.postRefresh()

	go func() {
		err := a.client.SetPaused(wantPause)
		snap, sErr := a.client.FetchDashboard()
		a.mu.Lock()
		a.busy = false
		if err != nil {
			if errors.Is(err, ErrUnauthorized) {
				a.unlocked = false
				a.snap = nil
			} else {
				a.errMsg = err.Error()
			}
		} else if sErr == nil {
			a.snap = snap
			a.errMsg = ""
		}
		a.mu.Unlock()
		a.postRefresh()
	}()
}

func (a *appWindow) lockNow() {
	go a.client.Logout()
	a.mu.Lock()
	a.unlocked = false
	a.snap = nil
	a.errMsg = ""
	a.infoMsg = ""
	a.mu.Unlock()
	a.clearPasswordText()
	procShowWindow.Call(a.pwEdit, swShow)
	procSetFocus.Call(a.pwEdit)
	a.postRefresh()
}

func (a *appWindow) openWebDashboard() {
	verb, _ := windows.UTF16PtrFromString("open")
	urlPtr, _ := windows.UTF16PtrFromString(a.client.BaseURL())
	procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(urlPtr)), 0, 0, swShow)
}

func (a *appWindow) handleButtonClick(id string) {
	switch id {
	case "unlock":
		a.triggerUnlock()
	case "web":
		a.openWebDashboard()
	case "lock":
		a.lockNow()
	case "refresh":
		a.fetchDashboardAsync()
	case "pause":
		a.togglePauseAsync()
	}
}

func wndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	app := activeApp
	if app == nil {
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}

	switch msg {
	case wmEraseBkgnd:
		return 1

	case wmCtlColorEdit:
		if lParam == app.pwEdit {
			procSetTextColor.Call(wParam, colText)
			procSetBkColor.Call(wParam, colBg)
			return app.editBrush
		}

	case wmAppRefresh:
		app.mu.Lock()
		unlocked := app.unlocked
		app.mu.Unlock()
		if unlocked {
			app.clearPasswordText()
			procShowWindow.Call(app.pwEdit, swHide)
		} else {
			procShowWindow.Call(app.pwEdit, swShow)
		}
		procInvalidateRect.Call(hwnd, 0, 0)
		return 0

	case wmTimer:
		if wParam == timerIDAuto {
			app.mu.Lock()
			unlocked := app.unlocked
			app.mu.Unlock()
			if unlocked {
				app.fetchDashboardAsync()
			} else {
				app.checkHealthAsync()
			}
		}
		return 0

	case wmMouseMove:
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		hit := ""
		for _, b := range app.buttons {
			if x >= b.rect.Left && x <= b.rect.Right && y >= b.rect.Top && y <= b.rect.Bottom {
				hit = b.id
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
		for _, b := range app.buttons {
			if x >= b.rect.Left && x <= b.rect.Right && y >= b.rect.Top && y <= b.rect.Bottom {
				app.handleButtonClick(b.id)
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

func (a *appWindow) drawRoundBox(hdc uintptr, rc winRect, radius int32, fillCol, borderCol uintptr) {
	brush, _, _ := procCreateSolidBrush.Call(fillCol)
	pen, _, _ := procCreatePen.Call(psSolid, 1, borderCol)
	oldBrush, _, _ := procSelectObject.Call(hdc, brush)
	oldPen, _, _ := procSelectObject.Call(hdc, pen)
	procRoundRect.Call(
		hdc,
		uintptr(rc.Left), uintptr(rc.Top), uintptr(rc.Right), uintptr(rc.Bottom),
		uintptr(radius), uintptr(radius),
	)
	procSelectObject.Call(hdc, oldBrush)
	procSelectObject.Call(hdc, oldPen)
	procDeleteObject.Call(brush)
	procDeleteObject.Call(pen)
}

func (a *appWindow) drawText(hdc uintptr, text string, rc winRect, font uintptr, col uintptr, flags uint32) {
	u, _ := windows.UTF16FromString(text)
	if len(u) <= 1 {
		return
	}
	oldFont, _, _ := procSelectObject.Call(hdc, font)
	procSetTextColor.Call(hdc, col)
	procSetBkMode.Call(hdc, transparentBk)
	procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&rc)), uintptr(flags))
	procSelectObject.Call(hdc, oldFont)
}

func (a *appWindow) drawButton(hdc uintptr, b uiButton) {
	bg := b.bg
	if a.hoverID == b.id && b.hoverBg != 0 {
		bg = b.hoverBg
	}
	a.drawRoundBox(hdc, b.rect, a.s(8), bg, b.border)
	a.drawText(hdc, b.label, b.rect, a.fontBold, b.fg, dtCenter|dtVCenter|dtSingleLine)
}

func (a *appWindow) drawPill(hdc uintptr, text string, x, y int32, fg, bg uintptr) int32 {
	w := a.s(int32(len(text)*7 + 18))
	h := a.s(20)
	rc := winRect{Left: x, Top: y, Right: x + w, Bottom: y + h}
	a.drawRoundBox(hdc, rc, a.s(10), bg, bg)
	a.drawText(hdc, text, rc, a.fontLabel, fg, dtCenter|dtVCenter|dtSingleLine)
	return w
}

func (a *appWindow) paint() {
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

	bgBrush, _, _ := procCreateSolidBrush.Call(colBg)
	procFillRect.Call(memDC, uintptr(unsafe.Pointer(&rc)), bgBrush)
	procDeleteObject.Call(bgBrush)

	a.mu.Lock()
	unlocked := a.unlocked
	online := a.daemonOnline
	busy := a.busy
	errMsg := a.errMsg
	infoMsg := a.infoMsg
	snap := a.snap
	a.mu.Unlock()

	a.buttons = nil

	if !unlocked {
		a.paintLogin(memDC, rc, online, busy, errMsg, infoMsg)
	} else {
		a.paintDashboard(memDC, rc, snap, busy, errMsg)
	}

	procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, srcCopy)
}

func (a *appWindow) paintLogin(hdc uintptr, rc winRect, online, busy bool, errMsg, infoMsg string) {
	cardW := a.s(360)
	cardH := a.s(245)
	cardX := (rc.Right - cardW) / 2
	cardY := a.s(145)

	cardRc := winRect{Left: cardX, Top: cardY, Right: cardX + cardW, Bottom: cardY + cardH}
	a.drawRoundBox(hdc, cardRc, a.s(12), colSurface, colBorder)

	a.drawText(hdc, "ScreenLog", winRect{cardX + a.s(24), cardY + a.s(22), cardX + a.s(210), cardY + a.s(52)}, a.fontTitle, colText, dtLeft|dtVCenter|dtSingleLine)

	if online {
		a.drawPill(hdc, "ONLINE", cardX+cardW-a.s(86), cardY+a.s(27), colOk, colOkBg)
	} else {
		a.drawPill(hdc, "OFFLINE", cardX+cardW-a.s(92), cardY+a.s(27), colDanger, colDangerBg)
	}

	a.drawText(hdc, "Local Activity & Browser Monitor", winRect{cardX + a.s(24), cardY + a.s(52), cardX + cardW - a.s(24), cardY + a.s(72)}, a.fontSub, colMuted, dtLeft|dtSingleLine)
	a.drawText(hdc, "MASTER PASSWORD", winRect{cardX + a.s(24), cardY + a.s(82), cardX + cardW - a.s(24), cardY + a.s(98)}, a.fontLabel, colMuted, dtLeft|dtSingleLine)

	// Input container border around native EDIT box
	inputRc := winRect{cardX + a.s(24), cardY + a.s(102), cardX + cardW - a.s(24), cardY + a.s(138)}
	a.drawRoundBox(hdc, inputRc, a.s(8), colBg, colBorder)

	btnLabel := "Unlock"
	if busy {
		btnLabel = "Unlocking..."
	}
	unlockBtn := uiButton{
		id:      "unlock",
		label:   btnLabel,
		rect:    winRect{cardX + a.s(24), cardY + a.s(154), cardX + cardW - a.s(24), cardY + a.s(190)},
		bg:      colAccent,
		hoverBg: colAccentHover,
		fg:      colAccentDark,
		border:  colAccent,
	}
	a.buttons = append(a.buttons, unlockBtn)
	a.drawButton(hdc, unlockBtn)

	msgRc := winRect{cardX + a.s(24), cardY + a.s(202), cardX + cardW - a.s(24), cardY + a.s(232)}
	if errMsg != "" {
		a.drawText(hdc, errMsg, msgRc, a.fontSmall, colDanger, dtLeft|dtSingleLine|dtEndEllipsis)
	} else if infoMsg != "" {
		a.drawText(hdc, infoMsg, msgRc, a.fontSmall, colAccent, dtLeft|dtSingleLine|dtEndEllipsis)
	} else {
		a.drawText(hdc, "100% local · Protected desktop shortcut", msgRc, a.fontSmall, colMuted, dtCenter|dtSingleLine)
	}
}

func (a *appWindow) paintDashboard(hdc uintptr, rc winRect, snap *DashboardSnapshot, busy bool, errMsg string) {
	pad := a.s(18)
	w := rc.Right

	// Header bar
	hdrH := a.s(54)
	hdrRc := winRect{0, 0, w, hdrH}
	hdrBrush, _, _ := procCreateSolidBrush.Call(colSurface)
	procFillRect.Call(hdc, uintptr(unsafe.Pointer(&hdrRc)), hdrBrush)
	procDeleteObject.Call(hdrBrush)

	a.drawText(hdc, "ScreenLog", winRect{pad, a.s(12), a.s(150), a.s(42)}, a.fontTitle, colText, dtLeft|dtVCenter|dtSingleLine)

	if snap == nil || !snap.Online {
		a.drawPill(hdc, "OFFLINE", a.s(132), a.s(17), colDanger, colDangerBg)
	} else if snap.Paused {
		a.drawPill(hdc, "PAUSED", a.s(132), a.s(17), colWarn, colWarnBg)
	} else {
		a.drawPill(hdc, "ACTIVE", a.s(132), a.s(17), colOk, colOkBg)
	}

	lockBtn := uiButton{
		id:      "lock",
		label:   "Lock",
		rect:    winRect{w - pad - a.s(64), a.s(13), w - pad, a.s(41)},
		bg:      colBg,
		hoverBg: colSurfaceHov,
		fg:      colText,
		border:  colBorder,
	}
	webBtn := uiButton{
		id:      "web",
		label:   "Web UI",
		rect:    winRect{lockBtn.rect.Left - a.s(80), a.s(13), lockBtn.rect.Left - a.s(8), a.s(41)},
		bg:      colBg,
		hoverBg: colSurfaceHov,
		fg:      colAccent,
		border:  colBorder,
	}
	a.buttons = append(a.buttons, webBtn, lockBtn)
	a.drawButton(hdc, webBtn)
	a.drawButton(hdc, lockBtn)

	y := hdrH + a.s(14)

	// 2 KPI Cards
	gap := a.s(12)
	kpiW := (w - pad*2 - gap) / 2
	kpiH := a.s(70)
	kpi1 := winRect{pad, y, pad + kpiW, y + kpiH}
	kpi2 := winRect{pad + kpiW + gap, y, w - pad, y + kpiH}
	a.drawRoundBox(hdc, kpi1, a.s(10), colSurface, colBorder)
	a.drawRoundBox(hdc, kpi2, a.s(10), colSurface, colBorder)

	activeVal := "0s"
	idleVal := "0s"
	if snap != nil {
		activeVal = FormatDuration(snap.ActiveSeconds)
		idleVal = FormatDuration(snap.IdleSeconds)
	}
	a.drawText(hdc, "ACTIVE (24H)", winRect{kpi1.Left + a.s(14), kpi1.Top + a.s(10), kpi1.Right - a.s(10), kpi1.Top + a.s(26)}, a.fontLabel, colMuted, dtLeft|dtSingleLine)
	a.drawText(hdc, activeVal, winRect{kpi1.Left + a.s(14), kpi1.Top + a.s(28), kpi1.Right - a.s(10), kpi1.Bottom - a.s(8)}, a.fontKPI, colAccent, dtLeft|dtVCenter|dtSingleLine)

	a.drawText(hdc, "IDLE (24H)", winRect{kpi2.Left + a.s(14), kpi2.Top + a.s(10), kpi2.Right - a.s(10), kpi2.Top + a.s(26)}, a.fontLabel, colMuted, dtLeft|dtSingleLine)
	a.drawText(hdc, idleVal, winRect{kpi2.Left + a.s(14), kpi2.Top + a.s(28), kpi2.Right - a.s(10), kpi2.Bottom - a.s(8)}, a.fontKPI, colText, dtLeft|dtVCenter|dtSingleLine)

	y += kpiH + a.s(12)

	// Current Foreground + Health Card
	nowH := a.s(70)
	nowRc := winRect{pad, y, w - pad, y + nowH}
	a.drawRoundBox(hdc, nowRc, a.s(10), colSurface, colBorder)
	a.drawText(hdc, "NOW TRACKING", winRect{nowRc.Left + a.s(14), nowRc.Top + a.s(9), nowRc.Right - a.s(14), nowRc.Top + a.s(24)}, a.fontLabel, colMuted, dtLeft|dtSingleLine)

	curLine := "Waiting for activity..."
	metaLine := "Local SQLite (30-day rolling)"
	if snap != nil {
		if snap.CurrentProcess != "" {
			if snap.CurrentTitle != "" {
				curLine = snap.CurrentProcess + " — " + snap.CurrentTitle
			} else {
				curLine = snap.CurrentProcess
			}
		}
		mode := "Portable Mode"
		if snap.ServiceMode {
			mode = "Hardened Service Mode"
		}
		metaLine = fmt.Sprintf("%s  ·  DB %s  ·  %d sessions  ·  %d tabs",
			mode, FormatBytes(snap.DBSizeBytes), snap.SessionCount, snap.BrowserCount)
	}
	a.drawText(hdc, curLine, winRect{nowRc.Left + a.s(14), nowRc.Top + a.s(26), nowRc.Right - a.s(14), nowRc.Top + a.s(46)}, a.fontBold, colText, dtLeft|dtSingleLine|dtEndEllipsis)
	a.drawText(hdc, metaLine, winRect{nowRc.Left + a.s(14), nowRc.Top + a.s(47), nowRc.Right - a.s(14), nowRc.Bottom - a.s(6)}, a.fontSmall, colMuted, dtLeft|dtSingleLine|dtEndEllipsis)

	y += nowH + a.s(12)

	// Top Apps Card
	appsH := a.s(154)
	appsRc := winRect{pad, y, w - pad, y + appsH}
	a.drawRoundBox(hdc, appsRc, a.s(10), colSurface, colBorder)
	a.drawText(hdc, "TOP APPS (24H)", winRect{appsRc.Left + a.s(14), appsRc.Top + a.s(10), appsRc.Right - a.s(14), appsRc.Top + a.s(26)}, a.fontLabel, colMuted, dtLeft|dtSingleLine)

	if snap == nil || len(snap.TopApps) == 0 {
		a.drawText(hdc, "No app usage recorded yet.", winRect{appsRc.Left + a.s(14), appsRc.Top + a.s(42), appsRc.Right - a.s(14), appsRc.Top + a.s(64)}, a.fontBody, colMuted, dtLeft|dtSingleLine)
	} else {
		maxSec := snap.TopApps[0].TotalSeconds
		if maxSec <= 0 {
			maxSec = 1
		}
		rowY := appsRc.Top + a.s(30)
		for _, item := range snap.TopApps {
			nameRc := winRect{appsRc.Left + a.s(14), rowY, appsRc.Left + a.s(175), rowY + a.s(20)}
			a.drawText(hdc, item.ProcessName, nameRc, a.fontBody, colText, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

			barLeft := appsRc.Left + a.s(182)
			barRight := appsRc.Right - a.s(82)
			barTop := rowY + a.s(6)
			barBot := rowY + a.s(14)
			a.drawRoundBox(hdc, winRect{barLeft, barTop, barRight, barBot}, a.s(4), colBarBg, colBarBg)
			fillW := int32((int64(barRight-barLeft) * item.TotalSeconds) / maxSec)
			if fillW < a.s(4) {
				fillW = a.s(4)
			}
			a.drawRoundBox(hdc, winRect{barLeft, barTop, barLeft + fillW, barBot}, a.s(4), colAccent, colAccent)

			durRc := winRect{appsRc.Right - a.s(76), rowY, appsRc.Right - a.s(14), rowY + a.s(20)}
			a.drawText(hdc, FormatDuration(item.TotalSeconds), durRc, a.fontSmall, colMuted, dtRight|dtVCenter|dtSingleLine)
			rowY += a.s(24)
		}
	}

	y += appsH + a.s(12)

	// Top Domains Card
	domH := a.s(126)
	domRc := winRect{pad, y, w - pad, y + domH}
	a.drawRoundBox(hdc, domRc, a.s(10), colSurface, colBorder)
	a.drawText(hdc, "TOP WEBSITES (24H)", winRect{domRc.Left + a.s(14), domRc.Top + a.s(10), domRc.Right - a.s(14), domRc.Top + a.s(26)}, a.fontLabel, colMuted, dtLeft|dtSingleLine)

	if snap == nil || len(snap.TopDomains) == 0 {
		a.drawText(hdc, "No browser domains recorded yet.", winRect{domRc.Left + a.s(14), domRc.Top + a.s(40), domRc.Right - a.s(14), domRc.Top + a.s(62)}, a.fontBody, colMuted, dtLeft|dtSingleLine)
	} else {
		maxSec := snap.TopDomains[0].TotalSeconds
		if maxSec <= 0 {
			maxSec = 1
		}
		rowY := domRc.Top + a.s(30)
		for _, item := range snap.TopDomains {
			nameRc := winRect{domRc.Left + a.s(14), rowY, domRc.Left + a.s(195), rowY + a.s(19)}
			a.drawText(hdc, item.Domain, nameRc, a.fontBody, colText, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

			barLeft := domRc.Left + a.s(202)
			barRight := domRc.Right - a.s(82)
			barTop := rowY + a.s(6)
			barBot := rowY + a.s(13)
			a.drawRoundBox(hdc, winRect{barLeft, barTop, barRight, barBot}, a.s(4), colBarBg, colBarBg)
			fillW := int32((int64(barRight-barLeft) * item.TotalSeconds) / maxSec)
			if fillW < a.s(4) {
				fillW = a.s(4)
			}
			a.drawRoundBox(hdc, winRect{barLeft, barTop, barLeft + fillW, barBot}, a.s(4), colOk, colOk)

			durRc := winRect{domRc.Right - a.s(76), rowY, domRc.Right - a.s(14), rowY + a.s(19)}
			a.drawText(hdc, FormatDuration(item.TotalSeconds), durRc, a.fontSmall, colMuted, dtRight|dtVCenter|dtSingleLine)
			rowY += a.s(22)
		}
	}

	y += domH + a.s(14)

	// Bottom Action Row
	btnH := a.s(32)
	refreshBtn := uiButton{
		id:      "refresh",
		label:   "Refresh",
		rect:    winRect{pad, y, pad + a.s(86), y + btnH},
		bg:      colSurface,
		hoverBg: colSurfaceHov,
		fg:      colText,
		border:  colBorder,
	}

	pauseLbl := "Pause"
	pauseBg := colWarnBg
	pauseFg := colWarn
	pauseBorder := colWarn
	if snap != nil && snap.Paused {
		pauseLbl = "Resume"
		pauseBg = colOkBg
		pauseFg = colOk
		pauseBorder = colOk
	}
	if busy {
		pauseLbl = "..."
	}
	pauseBtn := uiButton{
		id:      "pause",
		label:   pauseLbl,
		rect:    winRect{refreshBtn.rect.Right + a.s(10), y, refreshBtn.rect.Right + a.s(100), y + btnH},
		bg:      pauseBg,
		hoverBg: colSurfaceHov,
		fg:      pauseFg,
		border:  pauseBorder,
	}
	a.buttons = append(a.buttons, refreshBtn, pauseBtn)
	a.drawButton(hdc, refreshBtn)
	a.drawButton(hdc, pauseBtn)

	statusRight := ""
	statusCol := colMuted
	if errMsg != "" {
		statusRight = errMsg
		statusCol = colDanger
	} else if snap != nil {
		statusRight = "Updated " + snap.UpdatedAt.Format("15:04:05")
	}
	a.drawText(hdc, statusRight, winRect{pauseBtn.rect.Right + a.s(12), y, w - pad, y + btnH}, a.fontSmall, statusCol, dtRight|dtVCenter|dtSingleLine|dtEndEllipsis)
}
