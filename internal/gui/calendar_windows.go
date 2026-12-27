//go:build windows

package gui

import (
	"fmt"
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
	kind string // "prev", "next", "day", "today", "clear"
	date string // YYYY-MM-DD when kind == "day"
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

func utcPlus2Today() time.Time {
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

	today := utcPlus2Today()
	minDate := today.AddDate(0, 0, -30)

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
		minDate:   minDate,
		maxDate:   today,
		hoverIdx:  -1,
	}
	activeCal = cal

	pt := winPoint{X: anchor.Left, Y: anchor.Bottom + a.s(4)}
	procClientToScreen.Call(a.hwnd, uintptr(unsafe.Pointer(&pt)))

	pw := a.s(254)
	ph := a.s(276)
	screenW, _, _ := procGetSystemMetrics.Call(smCXScreen)
	screenH, _, _ := procGetSystemMetrics.Call(smCYScreen)
	if pt.X+pw > int32(screenW)-8 {
		pt.X = int32(screenW) - pw - 8
	}
	if pt.Y+ph > int32(screenH)-8 {
		pt.Y = int32(screenH) - ph - 8
	}
	if pt.X < 8 {
		pt.X = 8
	}
	if pt.Y < 8 {
		pt.Y = 8
	}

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
		if (wParam & 0xFFFF) == 0 { // WA_INACTIVE
			procDestroyWindow.Call(hwnd)
			return 0
		}

	case wmKeyDown:
		if wParam == vkEscape {
			procDestroyWindow.Call(hwnd)
			return 0
		}

	case wmMouseMove:
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		idx := -1
		for i, h := range cal.hits {
			if x >= h.rect.Left && x <= h.rect.Right && y >= h.rect.Top && y <= h.rect.Bottom {
				idx = i
				break
			}
		}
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
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		for _, h := range cal.hits {
			if x >= h.rect.Left && x <= h.rect.Right && y >= h.rect.Top && y <= h.rect.Bottom {
				switch h.kind {
				case "prev":
					if cal.canGoPrev() {
						t := time.Date(cal.viewYear, cal.viewMonth, 1, 0, 0, 0, 0, DisplayTZ).AddDate(0, -1, 0)
						cal.viewYear, cal.viewMonth = t.Year(), t.Month()
						cal.hoverIdx = -1
						procInvalidateRect.Call(hwnd, 0, 0)
					}
				case "next":
					if cal.canGoNext() {
						t := time.Date(cal.viewYear, cal.viewMonth, 1, 0, 0, 0, 0, DisplayTZ).AddDate(0, 1, 0)
						cal.viewYear, cal.viewMonth = t.Year(), t.Month()
						cal.hoverIdx = -1
						procInvalidateRect.Call(hwnd, 0, 0)
					}
				case "day":
					cal.owner.setSelectedDate(h.date)
					procDestroyWindow.Call(hwnd)
				case "today":
					cal.owner.setSelectedDate(utcPlus2Today().Format("2006-01-02"))
					procDestroyWindow.Call(hwnd)
				case "clear":
					cal.owner.clearSelectedDate()
					procDestroyWindow.Call(hwnd)
				}
				return 0
			}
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

	// Header: < Month YYYY >
	hdrTop := a.s(8)
	hdrH := a.s(26)
	prevRc := winRect{pad, hdrTop, pad + a.s(26), hdrTop + hdrH}
	nextRc := winRect{w - pad - a.s(26), hdrTop, w - pad, hdrTop + hdrH}

	prevCol := colDisabledText
	if c.canGoPrev() {
		prevCol = colText
		idx := len(c.hits)
		c.hits = append(c.hits, calHit{kind: "prev", rect: prevRc})
		if c.hoverIdx == idx {
			a.drawBorderBox(memDC, prevRc, a.s(4), colHoverFill, colHoverFill)
		}
	}
	a.drawText(memDC, "<", prevRc, a.fontUIBold, prevCol, dtCenter|dtVCenter|dtSingleLine)

	nextCol := colDisabledText
	if c.canGoNext() {
		nextCol = colText
		idx := len(c.hits)
		c.hits = append(c.hits, calHit{kind: "next", rect: nextRc})
		if c.hoverIdx == idx {
			a.drawBorderBox(memDC, nextRc, a.s(4), colHoverFill, colHoverFill)
		}
	}
	a.drawText(memDC, ">", nextRc, a.fontUIBold, nextCol, dtCenter|dtVCenter|dtSingleLine)

	monthTitle := fmt.Sprintf("%s %d", c.viewMonth.String(), c.viewYear)
	a.drawText(memDC, monthTitle, winRect{prevRc.Right, hdrTop, nextRc.Left, hdrTop + hdrH}, a.fontUIBold, colText, dtCenter|dtVCenter|dtSingleLine)

	// Weekday row (Monday first)
	wkTop := hdrTop + hdrH + a.s(6)
	cellW := (w - pad*2) / 7
	cellH := a.s(26)
	wkNames := []string{"Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"}
	for i, name := range wkNames {
		x := pad + int32(i)*cellW
		a.drawText(memDC, name, winRect{x, wkTop, x + cellW, wkTop + a.s(20)}, a.fontSmall, colMuted, dtCenter|dtVCenter|dtSingleLine)
	}

	// Day grid
	first := time.Date(c.viewYear, c.viewMonth, 1, 0, 0, 0, 0, DisplayTZ)
	offset := (int(first.Weekday()) + 6) % 7 // Monday = 0, Sunday = 6
	daysInMonth := first.AddDate(0, 1, -1).Day()
	todayStr := c.maxDate.Format("2006-01-02")

	a.mu.Lock()
	selStr := a.selectedDate
	a.mu.Unlock()

	gridTop := wkTop + a.s(22)
	for d := 1; d <= daysInMonth; d++ {
		slot := offset + (d - 1)
		row := slot / 7
		col := slot % 7
		x := pad + int32(col)*cellW
		y := gridTop + int32(row)*cellH
		cellRc := winRect{x + a.s(2), y + a.s(1), x + cellW - a.s(2), y + cellH - a.s(1)}

		curDate := time.Date(c.viewYear, c.viewMonth, d, 0, 0, 0, 0, DisplayTZ)
		dateStr := curDate.Format("2006-01-02")
		inRange := !curDate.Before(c.minDate) && !curDate.After(c.maxDate)

		if !inRange {
			a.drawText(memDC, fmt.Sprintf("%d", d), cellRc, a.fontSmall, colDisabledText, dtCenter|dtVCenter|dtSingleLine)
			continue
		}

		idx := len(c.hits)
		c.hits = append(c.hits, calHit{kind: "day", date: dateStr, rect: cellRc})

		isSelected := dateStr == selStr
		isToday := dateStr == todayStr
		isHover := c.hoverIdx == idx

		txtCol := colText
		font := a.fontUI
		if isSelected {
			a.drawBorderBox(memDC, cellRc, a.s(6), colAccentBlue, colAccentBlue)
			txtCol = colWhite
			font = a.fontUIBold
		} else if isHover {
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

		a.drawText(memDC, fmt.Sprintf("%d", d), cellRc, font, txtCol, dtCenter|dtVCenter|dtSingleLine)
	}

	// Bottom footer bar: Today | All (Clear)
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
