//go:build !windows

package platform

func LoopbackPeerExecutable(_, _ string) (uint32, string, bool) {
	return 0, "", false
}
