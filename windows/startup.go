package main

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

type StartItem struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Where   string `json:"where"`
	Command string `json:"command"`
	Path    string `json:"path"`
	Sign    string `json:"sign"`
	On      bool   `json:"on"`
	Mine    bool   `json:"mine"`
}

type Paused struct {
	Name    string `json:"name"`
	Kind    uint32 `json:"kind"`
	Data    string `json:"data"`
	Command string `json:"command"`
	File    string `json:"file"`
}

const (
	userRun    = "使用者登入："
	userFolder = "啟動資料夾："
)

func programPath(cmd string) string {
	cmd = strings.TrimSpace(expand(cmd))
	if strings.HasPrefix(cmd, `"`) {
		p, _, _ := strings.Cut(cmd[1:], `"`)
		return p
	}
	if i := strings.Index(strings.ToLower(cmd), ".exe"); i > 0 {
		return cmd[:i+4]
	}
	p, _, _ := strings.Cut(cmd, " ")
	return p
}

func expand(s string) string {
	buf := make([]uint16, 32768)
	n, _, _ := kernel32.NewProc("ExpandEnvironmentStringsW").Call(uintptr(unsafe.Pointer(w(s))), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || int(n) > len(buf) {
		return s
	}
	return syscall.UTF16ToString(buf)
}

func startupFolder() string {
	return filepath.Join(os.Getenv("APPDATA"), `Microsoft\Windows\Start Menu\Programs\Startup`)
}

func (g *Guard) startList() []StartItem {
	out := []StartItem{}
	add := func(id, cmd string, on, mine bool) {
		where, name, _ := strings.Cut(id, "：")
		p := programPath(cmd)
		if where == "啟動資料夾" {
			p = cmd
		}
		if p != "" && !filepath.IsAbs(p) {
			p = filepath.Join(os.Getenv("SystemRoot"), "System32", p)
		}
		sign := "unknown"
		if strings.EqualFold(filepath.Ext(p), ".exe") {
			sign = signature(p)
		}
		out = append(out, StartItem{id, name, where, cmd, p, sign, on, mine})
	}
	for id, cmd := range startupItems() {
		mine := strings.HasPrefix(id, userRun) || strings.HasPrefix(id, userFolder) && within(cmd, startupFolder())
		add(id, cmd, true, mine && !strings.HasSuffix(id, "：ShieldDesk"))
	}
	g.store.mu.Lock()
	for id, p := range g.store.Paused {
		add(id, p.Command, false, true)
	}
	g.store.mu.Unlock()
	order := map[string]int{"none": 0, "invalid": 0, "unknown": 1, "valid": 2, "system": 3}
	sort.Slice(out, func(i, j int) bool {
		if a, b := order[out[i].Sign], order[out[j].Sign]; a != b {
			return a < b
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func (g *Guard) startSwitch(id string, on bool) error {
	s := g.store
	fail := errors.New("無法更改這個項目，請到 Windows 的啟動設定更改")
	var h syscall.Handle
	open := func() bool {
		return syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, w(runKey), 0, syscall.KEY_READ|0x2, &h) == nil
	}
	remember := func(cmd string) {
		s.mu.Lock()
		if on {
			delete(s.Paused, id)
			s.Startup[id] = cmd
		} else {
			delete(s.Startup, id)
		}
		s.dirty = true
		s.mu.Unlock()
		s.flush()
	}
	if on {
		s.mu.Lock()
		p, ok := s.Paused[id]
		s.mu.Unlock()
		if !ok {
			return fail
		}
		if p.File != "" {
			to := filepath.Join(startupFolder(), p.Name)
			if _, err := os.Stat(to); err == nil || os.Rename(p.File, to) != nil {
				return fail
			}
			remember(to)
		} else {
			b, err := base64.StdEncoding.DecodeString(p.Data)
			if err != nil || len(b) == 0 || !open() {
				return fail
			}
			defer syscall.RegCloseKey(h)
			if r, _, _ := pSetValue.Call(uintptr(h), uintptr(unsafe.Pointer(w(p.Name))), 0, uintptr(p.Kind), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))); r != 0 {
				return fail
			}
			remember(p.Command)
		}
		s.log("info", "已恢復開機啟動", p.Name, "")
		return nil
	}
	cmd, ok := startupItems()[id]
	if !ok {
		return fail
	}
	keep := Paused{Command: cmd}
	if name, is := strings.CutPrefix(id, userRun); is && name != "ShieldDesk" {
		if !open() {
			return fail
		}
		defer syscall.RegCloseKey(h)
		size := uint32(32768)
		b := make([]byte, size)
		if syscall.RegQueryValueEx(h, w(name), nil, &keep.Kind, &b[0], &size) != nil || size == 0 {
			return fail
		}
		keep.Name, keep.Data = name, base64.StdEncoding.EncodeToString(b[:size])
	} else if name, is := strings.CutPrefix(id, userFolder); is && within(cmd, startupFolder()) {
		dir := filepath.Join(s.dir, "startup")
		os.MkdirAll(dir, 0o700)
		keep.Name, keep.File = name, filepath.Join(dir, newID()+filepath.Ext(name))
	} else {
		return fail
	}
	s.mu.Lock()
	s.Paused[id] = keep
	s.dirty = true
	s.mu.Unlock()
	s.flush()
	done := false
	if keep.File != "" {
		done = os.Rename(cmd, keep.File) == nil
	} else {
		r, _, _ := pDelValue.Call(uintptr(h), uintptr(unsafe.Pointer(w(keep.Name))))
		done = r == 0
	}
	if !done {
		s.mu.Lock()
		delete(s.Paused, id)
		s.mu.Unlock()
		return fail
	}
	remember("")
	s.log("info", "已停用開機啟動", keep.Name, "")
	return nil
}

var menuKeys = []string{`HKCU\Software\Classes\*\shell\ShieldDesk`, `HKCU\Software\Classes\Directory\shell\ShieldDesk`, `HKCU\Software\Classes\Drive\shell\ShieldDesk`}

func menuOn() bool {
	var h syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, w(`Software\Classes\Directory\shell\ShieldDesk\command`), 0, syscall.KEY_READ, &h) != nil {
		return false
	}
	syscall.RegCloseKey(h)
	return true
}

func setMenu(on bool) error {
	for _, k := range menuKeys {
		if !on {
			hidden("reg", "delete", k, "/f").Run()
			continue
		}
		exe := exePath()
		for _, a := range [][]string{{k, "/ve", "/d", "用資安防護台掃描"}, {k, "/v", "Icon", "/d", exe}, {k + `\command`, "/ve", "/d", `"` + exe + `" -scan "%1"`}} {
			if hidden("reg", append(append([]string{"add"}, a...), "/f")...).Run() != nil {
				return errors.New("無法加入右鍵選單，可能被防毒軟體或管理員原則擋下")
			}
		}
	}
	return nil
}
