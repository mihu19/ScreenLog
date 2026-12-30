//go:build !windows

package platform

func readExecutableDisplayName(_ string) string {
	return ""
}
