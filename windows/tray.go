package main

import (
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

type notifyData struct {
	Size           uint32
	Wnd            uintptr
	ID, Flags, Msg uint32
	Icon           uintptr
	Tip            [128]uint16
	State, Mask    uint32
	Info           [256]uint16
	Version        uint32
	InfoTitle      [64]uint16
	InfoFlags      uint32
	GUID           syscall.GUID
	BalloonIcon    uintptr
}

type wndClass struct {
	Size, Style                        uint32
	Proc                               uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background uintptr
	Menu, Class                        *uint16
	IconSm                             uintptr
}

type winMsg struct {
	Wnd            uintptr
	Msg            uint32
	WParam, LParam uintptr
	Time           uint32
	X, Y           int32
	_              uint32
}

var (
	pNotify  = shell32.NewProc("Shell_NotifyIconW")
	pDefProc = user32.NewProc("DefWindowProcW")
	pPost    = user32.NewProc("PostMessageW")
	tray     notifyData
	trayMu   sync.Mutex
)

func put(dst []uint16, s string) {
	u := syscall.StringToUTF16(s)
	if len(u) > len(dst) {
		u = append(u[:len(dst)-1:len(dst)-1], 0)
	}
	copy(dst, u)
}

func notify(title, text string) {
	trayMu.Lock()
	defer trayMu.Unlock()
	if tray.Wnd == 0 {
		return
	}
	d := tray
	d.Flags = 0x10
	d.InfoFlags = 2
	put(d.InfoTitle[:], title)
	if text == "" {
		text = "打開資安防護台查看"
	}
	put(d.Info[:], text)
	pNotify.Call(1, uintptr(unsafe.Pointer(&d)))
}

func runTray(open, quit func()) {
	runtime.LockOSThread()
	inst, _, _ := kernel32.NewProc("GetModuleHandleW").Call(0)
	icon, _, _ := user32.NewProc("LoadIconW").Call(inst, 1)
	restart, _, _ := user32.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(w("TaskbarCreated"))))
	menu := func(wnd uintptr) {
		m, _, _ := user32.NewProc("CreatePopupMenu").Call()
		add := user32.NewProc("AppendMenuW")
		add.Call(m, 0, 1, uintptr(unsafe.Pointer(w("開啟資安防護台"))))
		add.Call(m, 0x800, 0, 0)
		add.Call(m, 0, 2, uintptr(unsafe.Pointer(w("結束防護"))))
		var pt [2]int32
		user32.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&pt)))
		user32.NewProc("SetForegroundWindow").Call(wnd)
		r, _, _ := user32.NewProc("TrackPopupMenu").Call(m, 0x100, uintptr(pt[0]), uintptr(pt[1]), 0, wnd, 0)
		user32.NewProc("DestroyMenu").Call(m)
		switch r {
		case 1:
			go open()
		case 2:
			go quit()
		}
	}
	proc := syscall.NewCallback(func(wnd, msg, wp, lp uintptr) uintptr {
		switch {
		case msg == 0x8001 && lp == 0x202:
			go open()
			return 0
		case msg == 0x8001 && lp == 0x205:
			menu(wnd)
			return 0
		case msg == restart && restart != 0:
			trayMu.Lock()
			pNotify.Call(0, uintptr(unsafe.Pointer(&tray)))
			trayMu.Unlock()
			return 0
		case msg == 0x11:
			return 1
		}
		r, _, _ := pDefProc.Call(wnd, msg, wp, lp)
		return r
	})
	name := w("ShieldDeskTray")
	c := wndClass{Proc: proc, Instance: inst, Icon: icon, Class: name}
	c.Size = uint32(unsafe.Sizeof(c))
	user32.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&c)))
	wnd, _, _ := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), 0, 0, 0, 0, 0, 0, 0, inst, 0)
	trayMu.Lock()
	tray = notifyData{Wnd: wnd, ID: 1, Flags: 7, Msg: 0x8001, Icon: icon}
	tray.Size = uint32(unsafe.Sizeof(tray))
	put(tray.Tip[:], "資安防護台")
	pNotify.Call(0, uintptr(unsafe.Pointer(&tray)))
	trayMu.Unlock()
	get := user32.NewProc("GetMessageW")
	send := user32.NewProc("DispatchMessageW")
	var m winMsg
	for {
		r, _, _ := get.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		send.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func closeTray() {
	trayMu.Lock()
	defer trayMu.Unlock()
	if tray.Wnd != 0 {
		pNotify.Call(2, uintptr(unsafe.Pointer(&tray)))
	}
}
