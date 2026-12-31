package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	ntdll    = syscall.NewLazyDLL("ntdll.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	ole32    = syscall.NewLazyDLL("ole32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")

	pImageName  = kernel32.NewProc("QueryFullProcessImageNameW")
	pIoCounters = kernel32.NewProc("GetProcessIoCounters")
	pMutex      = kernel32.NewProc("CreateMutexW")
	pSuspend    = ntdll.NewProc("NtSuspendProcess")
	pResume     = ntdll.NewProc("NtResumeProcess")
	pEnumValue  = advapi32.NewProc("RegEnumValueW")
	pSetValue   = advapi32.NewProc("RegSetValueExW")
	pDelValue   = advapi32.NewProc("RegDeleteValueW")
	pKnown      = shell32.NewProc("SHGetKnownFolderPath")
	pFree       = ole32.NewProc("CoTaskMemFree")
)

func w(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	return p
}

func knownFolder(g syscall.GUID) string {
	var p *uint16
	r, _, _ := pKnown.Call(uintptr(unsafe.Pointer(&g)), 0, 0, uintptr(unsafe.Pointer(&p)))
	if r != 0 || p == nil {
		return ""
	}
	defer pFree.Call(uintptr(unsafe.Pointer(p)))
	return syscall.UTF16ToString(unsafe.Slice(p, 32768)[:strlen(p)])
}

func strlen(p *uint16) int {
	n := 0
	for *(*uint16)(unsafe.Add(unsafe.Pointer(p), n*2)) != 0 {
		n++
	}
	return n
}

func userFolders() []string {
	ids := []syscall.GUID{
		{Data1: 0x374DE290, Data2: 0x123F, Data3: 0x4565, Data4: [8]byte{0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B}},
		{Data1: 0xB4BFCC3A, Data2: 0xDB2C, Data3: 0x424C, Data4: [8]byte{0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41}},
		{Data1: 0xFDD39AD0, Data2: 0x238F, Data3: 0x46AF, Data4: [8]byte{0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7}},
		{Data1: 0x33E28130, Data2: 0x4E1E, Data3: 0x4676, Data4: [8]byte{0x83, 0x5A, 0x98, 0x39, 0x5C, 0x3B, 0xC3, 0xBB}},
	}
	home, _ := os.UserHomeDir()
	var out []string
	for i, g := range ids {
		p := knownFolder(g)
		if p == "" {
			p = filepath.Join(home, []string{"Downloads", "Desktop", "Documents", "Pictures"}[i])
		}
		if st, err := os.Stat(p); err != nil || !st.IsDir() {
			continue
		}
		dup := false
		for _, o := range out {
			dup = dup || within(p, o)
		}
		if !dup {
			out = append(out, p)
		}
	}
	return out
}

func within(p, dir string) bool {
	p, dir = strings.ToLower(filepath.Clean(p)), strings.ToLower(filepath.Clean(dir))
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, `\`)+`\`)
}

type change struct {
	action uint32
	path   string
}

func watchDir(dir string, out chan<- change, lost func()) error {
	h, err := syscall.CreateFile(w(dir), syscall.FILE_LIST_DIRECTORY, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	go func() {
		defer syscall.CloseHandle(h)
		buf := make([]uint32, 16384)
		fails := 0
		for {
			var n uint32
			err := syscall.ReadDirectoryChanges(h, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*4), true, 0x1|0x2|0x8|0x10, &n, nil, 0)
			if err != nil {
				if fails++; fails > 5 {
					lost()
					return
				}
				time.Sleep(time.Second)
				continue
			}
			fails = 0
			b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), len(buf)*4)
			for off := uint32(0); n > 0 && off+12 <= n; {
				i := (*syscall.FileNotifyInformation)(unsafe.Pointer(&b[off]))
				name := syscall.UTF16ToString(unsafe.Slice(&i.FileName, i.FileNameLength/2))
				out <- change{i.Action, filepath.Join(dir, name)}
				if i.NextEntryOffset == 0 {
					break
				}
				off += i.NextEntryOffset
			}
		}
	}()
	return nil
}

type proc struct {
	PID     uint32
	Name    string
	Path    string
	Started time.Time
	Writes  uint64
}

func inspectProc(pid uint32) (proc, bool) {
	p := proc{PID: pid}
	h, err := syscall.OpenProcess(0x1000, false, pid)
	if err != nil {
		return p, false
	}
	defer syscall.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if r, _, _ := pImageName.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))); r != 0 {
		p.Path = syscall.UTF16ToString(buf[:n])
		p.Name = filepath.Base(p.Path)
	}
	var c, x, k, u syscall.Filetime
	if syscall.GetProcessTimes(h, &c, &x, &k, &u) == nil {
		p.Started = time.Unix(0, c.Nanoseconds())
	}
	var io [6]uint64
	if r, _, _ := pIoCounters.Call(uintptr(h), uintptr(unsafe.Pointer(&io[0]))); r != 0 {
		p.Writes = io[1]
	}
	return p, true
}

func processes() map[uint32]proc {
	out := map[uint32]proc{}
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer syscall.CloseHandle(snap)
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		if p, ok := inspectProc(e.ProcessID); ok {
			p.Name = syscall.UTF16ToString(e.ExeFile[:])
			out[p.PID] = p
		}
	}
	return out
}

func control(pid uint32, started time.Time, do string) bool {
	h, err := syscall.OpenProcess(0x1000|0x0800|syscall.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	var c, x, k, u syscall.Filetime
	if syscall.GetProcessTimes(h, &c, &x, &k, &u) != nil || !time.Unix(0, c.Nanoseconds()).Equal(started) {
		return false
	}
	switch do {
	case "suspend":
		r, _, _ := pSuspend.Call(uintptr(h))
		return r == 0
	case "resume":
		r, _, _ := pResume.Call(uintptr(h))
		return r == 0
	}
	return syscall.TerminateProcess(h, 1) == nil
}

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func regValues(root syscall.Handle, key string) map[string]string {
	out := map[string]string{}
	var h syscall.Handle
	if syscall.RegOpenKeyEx(root, w(key), 0, syscall.KEY_READ|0x100, &h) != nil {
		return out
	}
	defer syscall.RegCloseKey(h)
	for i := 0; ; i++ {
		name, data := make([]uint16, 16384), make([]uint16, 16384)
		nn, nd := uint32(len(name)), uint32(len(data)*2)
		r, _, _ := pEnumValue.Call(uintptr(h), uintptr(i), uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&nn)), 0, 0, uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&nd)))
		if r == 234 {
			continue
		}
		if r != 0 {
			return out
		}
		out[syscall.UTF16ToString(name)] = syscall.UTF16ToString(data)
	}
}

func startupItems() map[string]string {
	out := map[string]string{}
	add := func(prefix string, m map[string]string) {
		for k, v := range m {
			out[prefix+k] = v
		}
	}
	add("使用者登入：", regValues(syscall.HKEY_CURRENT_USER, runKey))
	add("使用者登入一次：", regValues(syscall.HKEY_CURRENT_USER, runKey+"Once"))
	add("系統登入：", regValues(syscall.HKEY_LOCAL_MACHINE, runKey))
	add("系統登入一次：", regValues(syscall.HKEY_LOCAL_MACHINE, runKey+"Once"))
	add("系統登入 32 位元：", regValues(syscall.HKEY_LOCAL_MACHINE, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`))
	for _, base := range []string{os.Getenv("APPDATA"), os.Getenv("ProgramData")} {
		dir := filepath.Join(base, `Microsoft\Windows\Start Menu\Programs\Startup`)
		list, _ := os.ReadDir(dir)
		for _, f := range list {
			if !strings.EqualFold(f.Name(), "desktop.ini") {
				out["啟動資料夾："+f.Name()] = filepath.Join(dir, f.Name())
			}
		}
	}
	return out
}

func autostart() bool {
	var h syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, w(runKey), 0, syscall.KEY_READ, &h) != nil {
		return false
	}
	defer syscall.RegCloseKey(h)
	var kind, size uint32
	return syscall.RegQueryValueEx(h, w("ShieldDesk"), nil, &kind, nil, &size) == nil && size > 2
}

func setAutostart(on bool) bool {
	var h syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, w(runKey), 0, 0x2, &h) != nil {
		return false
	}
	defer syscall.RegCloseKey(h)
	if !on {
		pDelValue.Call(uintptr(h), uintptr(unsafe.Pointer(w("ShieldDesk"))))
		return true
	}
	exe, _ := os.Executable()
	v, _ := syscall.UTF16FromString(`"` + exe + `" -bg`)
	r, _, _ := pSetValue.Call(uintptr(h), uintptr(unsafe.Pointer(w("ShieldDesk"))), 0, 1, uintptr(unsafe.Pointer(&v[0])), uintptr(len(v)*2))
	return r == 0
}

func hidden(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func hide(path string) {
	syscall.SetFileAttributes(w(path), syscall.FILE_ATTRIBUTE_HIDDEN)
}

func defenderScan(path string) bool {
	exe := filepath.Join(os.Getenv("ProgramFiles"), `Windows Defender\MpCmdRun.exe`)
	if _, err := os.Stat(exe); err != nil {
		return false
	}
	c := hidden(exe, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation")
	if c.Start() != nil {
		return false
	}
	t := time.AfterFunc(2*time.Minute, func() { c.Process.Kill() })
	defer t.Stop()
	c.Wait()
	return c.ProcessState != nil && c.ProcessState.ExitCode() == 2
}

func openWindow(url string) {
	for _, base := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles"), os.Getenv("LOCALAPPDATA")} {
		for _, p := range []string{`Microsoft\Edge\Application\msedge.exe`, `Google\Chrome\Application\chrome.exe`} {
			exe := filepath.Join(base, p)
			if _, err := os.Stat(exe); base != "" && err == nil {
				if exec.Command(exe, "--app="+url, "--window-size=1100,740").Start() == nil {
					return
				}
			}
		}
	}
	exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func onlyInstance() bool {
	r, _, err := pMutex.Call(0, 0, uintptr(unsafe.Pointer(w("Local\\ShieldDesk-7f31"))))
	if r != 0 && err == syscall.ERROR_ALREADY_EXISTS {
		syscall.CloseHandle(syscall.Handle(r))
		return false
	}
	return r != 0
}
