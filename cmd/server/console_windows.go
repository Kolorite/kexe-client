//go:build windows

package main

import "golang.org/x/sys/windows"

func init() {
	k32 := windows.NewLazySystemDLL("kernel32.dll")
	_, _, _ = k32.NewProc("SetConsoleOutputCP").Call(65001)
	_, _, _ = k32.NewProc("SetConsoleCP").Call(65001)
}
