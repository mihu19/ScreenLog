//go:build windows

package platform

import (
	"encoding/binary"
	"net"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	afInet                   = 2
	afInet6                  = 23
	tcpTableOwnerPIDAll      = 5 // TCP_TABLE_OWNER_PID_ALL
	errInsufficientBufferWin = 122
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPid     uint32
}

func ntohsPort(p uint32) uint16 {
	return uint16((p&0xFF)<<8 | ((p >> 8) & 0xFF))
}

// LoopbackPeerExecutable resolves the owning PID and executable image path of a local
// client process connected to our loopback TCP server (remoteAddr -> localAddr).
func LoopbackPeerExecutable(remoteAddr, localAddr string) (uint32, string, bool) {
	rHost, rPortStr, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return 0, "", false
	}
	lHost, lPortStr, err := net.SplitHostPort(localAddr)
	if err != nil {
		return 0, "", false
	}
	rPort, err := strconv.Atoi(rPortStr)
	if err != nil || rPort <= 0 || rPort > 65535 {
		return 0, "", false
	}
	lPort, err := strconv.Atoi(lPortStr)
	if err != nil || lPort <= 0 || lPort > 65535 {
		return 0, "", false
	}

	rIP := net.ParseIP(rHost)
	lIP := net.ParseIP(lHost)
	if rIP == nil || lIP == nil {
		return 0, "", false
	}

	if r4, l4 := rIP.To4(), lIP.To4(); r4 != nil && l4 != nil {
		pid, ok := findLoopbackPIDv4(r4, uint16(rPort), l4, uint16(lPort))
		if !ok {
			return 0, "", false
		}
		return pid, getProcessImagePath(pid), true
	}

	r16, l16 := rIP.To16(), lIP.To16()
	if r16 != nil && l16 != nil {
		pid, ok := findLoopbackPIDv6(r16, uint16(rPort), l16, uint16(lPort))
		if !ok {
			return 0, "", false
		}
		return pid, getProcessImagePath(pid), true
	}
	return 0, "", false
}

func getExtendedTCPTableBuf(family uint32) ([]byte, bool) {
	var size uint32
	r, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), tcpTableOwnerPIDAll, 0)
	if r != errInsufficientBufferWin || size < 4 {
		return nil, false
	}
	// Allocate slight headroom for concurrent socket additions.
	size += 4096
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		r, _, _ = procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(family),
			tcpTableOwnerPIDAll,
			0,
		)
		if r == 0 {
			return buf, true
		}
		if r != errInsufficientBufferWin {
			return nil, false
		}
		size += 4096
	}
	return nil, false
}

func findLoopbackPIDv4(clientIP net.IP, clientPort uint16, serverIP net.IP, serverPort uint16) (uint32, bool) {
	buf, ok := getExtendedTCPTableBuf(afInet)
	if !ok || len(buf) < 4 {
		return 0, false
	}
	numEntries := int(binary.LittleEndian.Uint32(buf[:4]))
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	maxEntries := (len(buf) - 4) / rowSize
	if numEntries > maxEntries {
		numEntries = maxEntries
	}

	wantClientIP := binary.LittleEndian.Uint32(clientIP)
	wantServerIP := binary.LittleEndian.Uint32(serverIP)

	for i := 0; i < numEntries; i++ {
		off := 4 + i*rowSize
		row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[off]))
		if row.LocalAddr == wantClientIP &&
			ntohsPort(row.LocalPort) == clientPort &&
			row.RemoteAddr == wantServerIP &&
			ntohsPort(row.RemotePort) == serverPort {
			return row.OwningPid, true
		}
	}
	return 0, false
}

func findLoopbackPIDv6(clientIP net.IP, clientPort uint16, serverIP net.IP, serverPort uint16) (uint32, bool) {
	buf, ok := getExtendedTCPTableBuf(afInet6)
	if !ok || len(buf) < 4 {
		return 0, false
	}
	numEntries := int(binary.LittleEndian.Uint32(buf[:4]))
	rowSize := int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
	maxEntries := (len(buf) - 4) / rowSize
	if numEntries > maxEntries {
		numEntries = maxEntries
	}

	var wantClient, wantServer [16]byte
	copy(wantClient[:], clientIP)
	copy(wantServer[:], serverIP)

	for i := 0; i < numEntries; i++ {
		off := 4 + i*rowSize
		row := (*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[off]))
		if row.LocalAddr == wantClient &&
			ntohsPort(row.LocalPort) == clientPort &&
			row.RemoteAddr == wantServer &&
			ntohsPort(row.RemotePort) == serverPort {
			return row.OwningPid, true
		}
	}
	return 0, false
}
