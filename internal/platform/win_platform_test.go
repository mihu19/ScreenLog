//go:build windows

package platform

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsMonitorAndUIAInit(t *testing.T) {
	mon := NewActivityMonitor(time.Second)

	idle, err := mon.IdleDuration()
	if err != nil {
		t.Fatalf("IdleDuration failed: %v", err)
	}
	t.Logf("Current idle duration: %s", idle)

	win, err := mon.CurrentWindow()
	if err != nil {
		t.Fatalf("CurrentWindow failed: %v", err)
	}
	t.Logf("Current foreground window: proc=%q title=%q monitor=%q hwnd=%d",
		win.ProcessName, win.WindowTitle, win.MonitorID, win.WindowHandle)

	// Exercise pure-Go COM IUIAutomation initialization & query against the current window handle.
	uia := NewBrowserTabExtractor()
	defer uia.Close()
	res, err := uia.Extract(win.WindowHandle, win.ProcessName, win.WindowTitle)
	if err != nil {
		t.Fatalf("UIA Extract failed: %v", err)
	}
	t.Logf("UIA Extract completed cleanly: title=%q url=%q", res.PageTitle, res.URL)

	// Exercise Windows PE version.dll display name lookup against a standard system binary.
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	notepadPath := filepath.Join(sysRoot, "System32", "notepad.exe")
	if _, err := os.Stat(notepadPath); err == nil {
		desc := readExecutableDisplayName(notepadPath)
		if desc == "" {
			t.Fatalf("expected non-empty PE version description for %s", notepadPath)
		}
		t.Logf("PE version description for notepad.exe: %q", desc)
	}
}

func TestProtectedDesktopShortcut(t *testing.T) {
	tmp := t.TempDir()
	lnk := filepath.Join(tmp, "ScreenLog.lnk")
	target, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	restored, err := EnsureProtectedDesktopShortcut(lnk, target, "--bind 127.0.0.1:47821", "ScreenLog Test", false)
	if err != nil {
		t.Fatalf("EnsureProtectedDesktopShortcut failed: %v", err)
	}
	if !restored {
		t.Fatalf("expected restored=true on first creation")
	}
	fi, err := os.Stat(lnk)
	if err != nil || fi.Size() == 0 {
		t.Fatalf("expected non-empty .lnk file, err=%v", err)
	}

	// Second call should see existing shortcut and not recreate it.
	restored2, err := EnsureProtectedDesktopShortcut(lnk, target, "--bind 127.0.0.1:47821", "ScreenLog Test", false)
	if err != nil {
		t.Fatalf("second EnsureProtectedDesktopShortcut failed: %v", err)
	}
	if restored2 {
		t.Fatalf("expected restored=false when shortcut already exists")
	}

	// Verify ReadOnly attribute is set and ACL uses allow-only (RX) with no DENY ACE
	// (explicit DENY ACEs break Windows ShellExecute on .lnk files).
	if p, err := windows.UTF16PtrFromString(lnk); err == nil {
		attrs, err := windows.GetFileAttributes(p)
		if err != nil || (attrs&windows.FILE_ATTRIBUTE_READONLY) == 0 {
			t.Fatalf("expected FILE_ATTRIBUTE_READONLY to be set on shortcut (attrs=0x%x, err=%v)", attrs, err)
		}
	}
	out, err := exec.Command("icacls", lnk).CombinedOutput()
	if err != nil {
		t.Fatalf("icacls query failed: %v", err)
	}
	aclOut := strings.ToUpper(string(out))
	if strings.Contains(aclOut, "(DENY)") {
		t.Fatalf("shortcut must not contain explicit DENY ACE (breaks ShellExecute): %s", string(out))
	}
	if !strings.Contains(aclOut, "(RX)") {
		t.Fatalf("expected allow-only (RX) ACE on shortcut, got: %s", string(out))
	}

	// Standard (non-elevated) users must be blocked from deleting the shortcut directly.
	// Elevated runners (e.g., GitHub Actions Administrator) hold Administrators:(F) by design.
	if !IsElevated() {
		if err := os.Remove(lnk); err == nil {
			t.Fatalf("expected direct os.Remove on locked shortcut to fail for non-admin user, but it succeeded")
		}
	}

	// Authorized removal must unlock and delete cleanly.
	if err := RemoveProtectedDesktopShortcut(lnk); err != nil {
		t.Fatalf("RemoveProtectedDesktopShortcut failed: %v", err)
	}
	if _, err := os.Stat(lnk); !os.IsNotExist(err) {
		t.Fatalf("expected shortcut to be removed")
	}
}

func TestLocalDriveExecutableAndLoopbackPeerVerification(t *testing.T) {
	// UNC & device paths must be rejected to prevent outbound SMB/NTLM auth from SYSTEM.
	for _, bad := range []string{
		`\\attacker.example\share\evil.exe`,
		`//attacker.example/share/evil.exe`,
		`\\.\pipe\malicious`,
		`\\?\C:\Windows\System32\notepad.exe`,
		`relative\app.exe`,
		``,
	} {
		if isLocalDriveExecutable(bad) {
			t.Errorf("isLocalDriveExecutable(%q) = true, want false", bad)
		}
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	if !isLocalDriveExecutable(filepath.Join(sysRoot, "System32", "notepad.exe")) {
		t.Errorf("expected local System32 notepad.exe path to be allowed")
	}

	// Verify GetExtendedTcpTable accurately identifies our own PID & exe on a loopback TCP socket.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer clientConn.Close()
	serverConn := <-accepted
	defer serverConn.Close()

	pid, exe, ok := LoopbackPeerExecutable(serverConn.RemoteAddr().String(), serverConn.LocalAddr().String())
	if !ok {
		t.Fatalf("LoopbackPeerExecutable failed to resolve active loopback socket")
	}
	if int(pid) != os.Getpid() {
		t.Fatalf("expected peer PID %d, got %d", os.Getpid(), pid)
	}
	selfExe, _ := os.Executable()
	if !strings.EqualFold(filepath.Clean(exe), filepath.Clean(selfExe)) {
		t.Fatalf("expected peer exe %q, got %q", selfExe, exe)
	}
}
