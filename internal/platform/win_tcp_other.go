//go:build !windows

package platform

// LoopbackPeerExecutable is unsupported on non-Windows stubs.
func LoopbackPeerExecutable(_, _ string) (uint32, string, bool) {
	return 0, "", false
}
