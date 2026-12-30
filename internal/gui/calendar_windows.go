//go:build windows

package gui

import (
	"fmt"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procClientToScreen = user32.NewProc("ClientToScreen")
	procDestroyWindow  = user32.NewProc("DestroyWindow")
	procIsWindow       = user32.NewProc("IsWindow")
)

const (
	wsPopup        = 0x80000000
	wsClipSiblings = 0x04000000
	wsExTopmost    = 0x00000008
	wsExToolWindow = 0x00000080

	wmActivate = 0x0006
	wmKeyDown  = 0x0100
	vkEscape   = 0x1B

	calClassName = "ScreenLogCalendarPopup"
)

var (
	colDisabledText = rgb(192, 192, 192)
	calClassReg     bool
	activeCal       *calendarPopup
)

type calHit struct {
	kind string
	date string
	rect winRect
}

type calendarPopup struct {
	owner     *explorerWindow
	hwnd      uintptr
	viewYear  int
	viewMonth time.Month
	minDate   time.Time
	maxDate   time.Time
	hits      []calHit
	hoverIdx  int
}

func localToday() time.Time {
	now := time.Now().In(DisplayTZ)
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, DisplayTZ)
}

func (a *explorerWindow) toggleCalendarPopup(anchor winRect) {
	if activeCal != nil && activeCal.hwnd != 0 {
		if r, _, _ := procIsWindow.Call(activeCal.hwnd); r != 0 {
			procDestroyWindow.Call(activeCal.hwnd)
			return
		}
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsPtr, _ := windows.UTF16PtrFromString(calClassName)
	if !calClassReg {
		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			style:         0x0003,
			lpfnWndProc:   syscall.NewCallback(calendarWndProc),
			hInstance:     hInst,
			hCursor:       a.curArrow,
			lpszClassName: clsPtr,
		}
		if r, _, _ := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r != 0 {
			calClassReg = true
		}
	}

	today := localToday()
	viewY, viewM := today.Year(), today.Month()
	a.mu.Lock()
	sel := a.selectedDate
	a.mu.Unlock()
	if sel != "" {
		if t, err := time.ParseInLocation("2006-01-02", sel, DisplayTZ); err == nil {
			viewY, viewM = t.Year(), t.Month()
		}
	}

	cal := &calendarPopup{
		owner:     a,
		viewYear:  viewY,
		viewMonth: viewM,
		minDate:   today.AddDate(0, 0, -30),
		maxDate:   today,
		hoverIdx:  -1,
	}
	activeCal = cal

	pt := winPoint{X: anchor.Left, Y: anchor.Bottom + a.s(4)}
	procClientToScreen.Call(a.hwnd, uintptr(unsafe.Pointer(&pt)))

	pw, ph := a.s(254), a.s(276)
	screenW, _, _ := procGetSystemMetrics.Call(smCXScreen)
	screenH, _, _ := procGetSystemMetrics.Call(smCYScreen)
	pt.X = max(min(pt.X, int32(screenW)-pw-8), 8)
	pt.Y = max(min(pt.Y, int32(screenH)-ph-8), 8)

	empty, _ := windows.UTF16PtrFromString("")
	hwnd, _, _ := procCreateWindowExW.Call(
		wsExTopmost|wsExToolWindow,
		uintptr(unsafe.Pointer(clsPtr)),
		uintptr(unsafe.Pointer(empty)),
		wsPopup|wsClipSiblings,
		uintptr(pt.X), uintptr(pt.Y), uintptr(pw), uintptr(ph),
		a.hwnd, 0, hInst, 0,
	)
	if hwnd == 0 {
		activeCal = nil
		return
	}
	cal.hwnd = hwnd
	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)
}

func (c *calendarPopup) canGoPrev() bool {
	prevMonthLast := time.Date(c.viewYear, c.viewMonth, 1, 0, 0, 0, 0, DisplayTZ).AddDate(0, 0, -1)
	return !prevMonthLast.Before(c.minDate)
}

func (c *calendarPopup) canGoNext() bool {
	nextMonthFirst := time.Date(c.viewYear, c.viewMonth, 1, 0, 0, 0, 0, DisplayTZ).AddDate(0, 1, 0)
	return !nextMonthFirst.After(c.maxDate)
}

func (c *calendarPopup) hitIndexAt(x, y int32) int {
	for i, h := range c.hits {
		if h.rect.contains(x, y) {
			return i
		}
	}
	return -1
}

func calendarWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	cal := activeCal
	if cal == nil || cal.hwnd != hwnd {
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}

	switch msg {
	case wmEraseBkgnd:
		return 1

	case wmActivate:
		if (wParam & 0xFFFF) == 0 {
			procDestroyWindow.Call(hwnd)
			return 0
		}

	case wmKeyDown:
		if wParam == vkEscape {
			procDestroyWindow.Call(hwnd)
			return 0
		}

	case wmMouseMove:
		idx := cal.hitIndexAt(lParamCoords(lParam))
		if idx != cal.hoverIdx {
			cal.hoverIdx = idx
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case wmSetCursor:
		if (lParam & 0xFFFF) == 1 {
			if cal.hoverIdx >= 0 {
				procSetCursor.Call(cal.owner.curHand)
			} else {
				procSetCursor.Call(cal.owner.curArrow)
			}
			return 1
		}

	case wmLButtonUp:
		if idx := cal.hitIndexAt(lParamCoords(lParam)); idx >= 0 {
			cal.handleHit(cal.hits[idx])
		}
		return 0

	case wmPaint:
		cal.paint()
		return 0

	case wmDestroy:
		if activeCal == cal {
			activeCal = nil
		}
		return 0
	}

	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func (c *calendarPopup) handleHit(h calHit) {
	switch h.kind {
	case "prev":
		if c.canGoPrev() {
			t := time.Date(c.viewYear, c.viewMonth, 1, 0, 0, 0, 0, DisplayTZ).AddDate(0, -1, 0)
			c.viewYear, c.viewMonth = t.Year(), t.Month()
			c.hoverIdx = -1
			procInvalidateRect.Call(c.hwnd, 0, 0)
		}
	case "next":
		if c.canGoNext() {
			t := time.Date(c.viewYear, c.viewMonth, 1, 0, 0, 0, 0, DisplayTZ).AddDate(0, 1, 0)
			c.viewYear, c.viewMonth = t.Year(), t.Month()
			c.hoverIdx = -1
			procInvalidateRect.Call(c.hwnd, 0, 0)
		}
	case "day":
		c.owner.setSelectedDate(h.date)
		procDestroyWindow.Call(c.hwnd)
	case "today":
		c.owner.setSelectedDate(localToday().Format("2006-01-02"))
		procDestroyWindow.Call(c.hwnd)
	case "clear":
		c.owner.clearSelectedDate()
		procDestroyWindow.Call(c.hwnd)
	}
}

func (c *calendarPopup) paint() {
	a := c.owner
	var ps paintStruct
	hdc, _, _ := procBeginPaint.Call(c.hwnd, uintptr(unsafe.Pointer(&ps)))
	if hdc == 0 {
		return
	}
	defer procEndPaint.Call(c.hwnd, uintptr(unsafe.Pointer(&ps)))

	var rc winRect
	procGetClientRect.Call(c.hwnd, uintptr(unsafe.Pointer(&rc)))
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

	a.drawBorderBox(memDC, rc, 0, colWhite, colInputBord)

	c.hits = nil
	pad := a.s(10)

	hdrTop := a.s(8)
	hdrH := a.s(26)
	prevRc := winRect{pad, hdrTop, pad + a.s(26), hdrTop + hdrH}
	nextRc := winRect{w - pad - a.s(26), hdrTop, w - pad, hdrTop + hdrH}

	c.drawNavButton(memDC, "prev", "<", prevRc, c.canGoPrev())
	c.drawNavButton(memDC, "next", ">", nextRc, c.canGoNext())

	monthTitle := fmt.Sprintf("%s %d", c.viewMonth.String(), c.viewYear)
	a.drawText(memDC, monthTitle, winRect{prevRc.Right, hdrTop, nextRc.Left, hdrTop + hdrH}, a.fontUIBold, colText, dtCenter|dtVCenter|dtSingleLine)

	wkTop := hdrTop + hdrH + a.s(6)
	cellW := (w - pad*2) / 7
	cellH := a.s(26)
	for i, name := range []string{"Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"} {
		x := pad + int32(i)*cellW
		a.drawText(memDC, name, winRect{x, wkTop, x + cellW, wkTop + a.s(20)}, a.fontSmall, colMuted, dtCenter|dtVCenter|dtSingleLine)
	}

	first := time.Date(c.viewYear, c.viewMonth, 1, 0, 0, 0, 0, DisplayTZ)
	offset := (int(first.Weekday()) + 6) % 7
	daysInMonth := first.AddDate(0, 1, -1).Day()
	todayStr := c.maxDate.Format("2006-01-02")

	a.mu.Lock()
	selStr := a.selectedDate
	a.mu.Unlock()

	gridTop := wkTop + a.s(22)
	for d := 1; d <= daysInMonth; d++ {
		slot := offset + (d - 1)
		x := pad + int32(slot%7)*cellW
		y := gridTop + int32(slot/7)*cellH
		cellRc := winRect{x + a.s(2), y + a.s(1), x + cellW - a.s(2), y + cellH - a.s(1)}

		curDate := time.Date(c.viewYear, c.viewMonth, d, 0, 0, 0, 0, DisplayTZ)
		dateStr := curDate.Format("2006-01-02")
		dayText := strconv.Itoa(d)

		if curDate.Before(c.minDate) || curDate.After(c.maxDate) {
			a.drawText(memDC, dayText, cellRc, a.fontSmall, colDisabledText, dtCenter|dtVCenter|dtSingleLine)
			continue
		}

		idx := len(c.hits)
		c.hits = append(c.hits, calHit{kind: "day", date: dateStr, rect: cellRc})

		isSelected := dateStr == selStr
		isToday := dateStr == todayStr
		txtCol := colText
		font := a.fontUI
		if isSelected {
			a.drawBorderBox(memDC, cellRc, a.s(6), colAccentBlue, colAccentBlue)
			txtCol = colWhite
			font = a.fontUIBold
		} else if c.hoverIdx == idx {
			border := colHoverFill
			if isToday {
				border = colAccentBlue
			}
			a.drawBorderBox(memDC, cellRc, a.s(6), colHoverFill, border)
		} else if isToday {
			a.drawBorderBox(memDC, cellRc, a.s(6), colWhite, colAccentBlue)
			txtCol = colAccentBlue
			font = a.fontUIBold
		}

		a.drawText(memDC, dayText, cellRc, font, txtCol, dtCenter|dtVCenter|dtSingleLine)
	}

	footH := a.s(34)
	footTop := h - footH
	a.fillBox(memDC, winRect{1, footTop, w - 1, h - 1}, colChromeBg)
	a.drawLine(memDC, 1, footTop, w-1, footTop, colBorder)

	todayBtnRc := winRect{pad, footTop + a.s(5), pad + a.s(68), h - a.s(5)}
	clearBtnRc := winRect{w - pad - a.s(86), footTop + a.s(5), w - pad, h - a.s(5)}

	todayIdx := len(c.hits)
	c.hits = append(c.hits, calHit{kind: "today", rect: todayBtnRc})
	if c.hoverIdx == todayIdx {
		a.drawBorderBox(memDC, todayBtnRc, a.s(4), colHoverFill, colBorder)
	}
	a.drawText(memDC, "Today", todayBtnRc, a.fontUIBold, colAccentBlue, dtCenter|dtVCenter|dtSingleLine)

	clearIdx := len(c.hits)
	c.hits = append(c.hits, calHit{kind: "clear", rect: clearBtnRc})
	if c.hoverIdx == clearIdx {
		a.drawBorderBox(memDC, clearBtnRc, a.s(4), colHoverFill, colBorder)
	}
	a.drawText(memDC, "Clear Date", clearBtnRc, a.fontUI, colMuted, dtCenter|dtVCenter|dtSingleLine)

	procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, srcCopy)
}

func (c *calendarPopup) drawNavButton(hdc uintptr, kind, label string, rc winRect, enabled bool) {
	a := c.owner
	col := colDisabledText
	if enabled {
		col = colText
		idx := len(c.hits)
		c.hits = append(c.hits, calHit{kind: kind, rect: rc})
		if c.hoverIdx == idx {
			a.drawBorderBox(hdc, rc, a.s(4), colHoverFill, colHoverFill)
		}
	}
	a.drawText(hdc, label, rc, a.fontUIBold, col, dtCenter|dtVCenter|dtSingleLine)
}
