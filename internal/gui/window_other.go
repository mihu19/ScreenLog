//go:build !windows

package gui

import "errors"

func Run(_ string) error {
	return errors.New("minimal desktop GUI is supported on Windows only")
}
