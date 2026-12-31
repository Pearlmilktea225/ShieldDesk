package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	iphlpapi  = syscall.NewLazyDLL("iphlpapi.dll")
	wintrust  = syscall.NewLazyDLL("wintrust.dll")
	pTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	pVerify   = wintrust.NewProc("WinVerifyTrust")
	pQuery    = ntdll.NewProc("NtQueryInformationProcess")
)

var systemNames = set("svchost.exe lsass.exe csrss.exe winlogon.exe services.exe smss.exe wininit.exe spoolsv.exe taskhostw.exe dwm.exe explorer.exe rundll32.exe conhost.exe")

func commandLine(pid uint32) string {
	h, err := syscall.OpenProcess(0x1000, false, pid)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	buf := make([]uint64, 8300)
	var n uint32
	r, _, _ := pQuery.Call(uintptr(h), 60, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*8), uintptr(unsafe.Pointer(&n)))
	if r != 0 {
		return commandLineFromMemory(pid)
	}
	size := int(*(*uint16)(unsafe.Pointer(&buf[0]))) / 2
	return syscall.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[2])), min(size, 32000)))
}

func commandLineFromMemory(pid uint32) string {
	h, err := syscall.OpenProcess(0x0410, false, pid)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	read := kernel32.NewProc("ReadProcessMemory")
	at := func(addr uintptr, p unsafe.Pointer, n int) bool {
		r, _, _ := read.Call(uintptr(h), addr, uintptr(p), uintptr(n), 0)
		return r != 0
	}
	var info [6]uintptr
	if r, _, _ := pQuery.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&info[0])), 48, 0); r != 0 {
		return ""
	}
	var params uintptr
	var text struct {
		Len, Max uint16
		Buf      uintptr
	}
	if !at(info[1]+0x20, unsafe.Pointer(&params), 8) || !at(params+0x70, unsafe.Pointer(&text), 16) || text.Len < 2 {
		return ""
	}
	out := make([]uint16, text.Len/2)
	if !at(text.Buf, unsafe.Pointer(&out[0]), len(out)*2) {
		return ""
	}
	return syscall.UTF16ToString(out)
}

func judge(name, path, line string) (string, string) {
	n := strings.ToLower(name)
	if systemNames[n] && path != "" && !within(path, os.Getenv("SystemRoot")) {
		return "high", "名稱和 Windows 系統程式相同，但不在系統資料夾裡"
	}
	if e := ext(path); runExt[e] {
		base := filepath.Base(path)
		if in := ext(strings.TrimRight(strings.TrimSuffix(base, filepath.Ext(base)), " .")); baitExt[in] {
			return "high", "正在執行偽裝成 ." + in + " 的程式"
		}
	}
	l := strings.ToLower(line)
	has := func(words ...string) bool {
		for _, x := range words {
			if !strings.Contains(l, x) {
				return false
			}
		}
		return true
	}
	switch {
	case n == "vssadmin.exe" && has("delete", "shadows"), n == "wmic.exe" && has("shadowcopy", "delete"), n == "wbadmin.exe" && has("delete", "catalog"), n == "bcdedit.exe" && has("recoveryenabled", "no"):
		return "high", "正在刪除 Windows 還原點，這是勒索病毒加密前的常見動作"
	case n == "mshta.exe" && (has("http:") || has("https:") || has("javascript:")):
		return "high", "正在執行網路上的指令碼"
	case n == "powershell.exe" || n == "pwsh.exe":
		if (has(" -e") || has(" /e")) && has("hidden") && (has("-enc") || has("-ec ") || has("-e ")) {
			return "high", "在隱藏視窗執行編碼過的指令"
		}
		if (has("downloadstring") || has("invoke-webrequest") || has("iwr ") || has("irm ")) && (has("iex") || has("invoke-expression")) {
			return "warn", "下載網路上的指令並直接執行"
		}
	case n == "certutil.exe" && has("urlcache"), n == "bitsadmin.exe" && has("/transfer"):
		return "warn", "用系統工具在背景下載檔案"
	}
	return "ok", ""
}

func (g *Guard) freeze(p proc, why string) bool {
	if !control(p.PID, p.Started, "suspend") {
		return false
	}
	g.mu.Lock()
	g.frozen = append([]Frozen{{newID(), p.PID, p.Name, p.Path, why, time.Now().UnixMilli(), p.Started}}, g.frozen...)
	g.mu.Unlock()
	return true
}

func (g *Guard) watchProcesses() {
	seen := pids()
	for pid := range seen {
		g.checkProcess(pid)
	}
	for range time.Tick(time.Second) {
		now := pids()
		for pid, name := range now {
			if old, ok := seen[pid]; !ok || old != name {
				g.checkProcess(pid)
			}
		}
		seen = now
	}
}

func pids() map[uint32]string {
	out := map[uint32]string{}
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer syscall.CloseHandle(snap)
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		if e.ParentProcessID != uint32(os.Getpid()) {
			out[e.ProcessID] = syscall.UTF16ToString(e.ExeFile[:])
		}
	}
	return out
}

func (g *Guard) checkProcess(pid uint32) {
	g.mu.Lock()
	on := g.on && !g.closing
	g.mu.Unlock()
	if !on || pid < 8 || pid == uint32(os.Getpid()) {
		return
	}
	p, ok := inspectProc(pid)
	if !ok {
		return
	}
	if suspectable(p) {
		go signature(p.Path)
	}
	line := commandLine(pid)
	level, why := judge(p.Name, p.Path, line)
	if level == "ok" {
		return
	}
	g.store.mu.Lock()
	skip := g.store.Allowed["run:"+strings.ToLower(p.Path)] && len(line) < len(p.Path)+16
	g.store.mu.Unlock()
	if skip {
		return
	}
	if len(line) > 240 {
		line = line[:len(string([]rune(line)[:min(200, len([]rune(line)))]))] + "…"
	}
	if level == "high" && g.freeze(p, why) {
		g.store.mu.Lock()
		g.store.Blocked++
		g.store.dirty = true
		g.store.mu.Unlock()
		g.store.log("high", "已凍結可疑程式", why+"。"+p.Name+"："+line, p.Path)
		return
	}
	g.store.log(level, "發現可疑程式", why+"。"+p.Name+"："+line, p.Path)
}

type trustFile struct {
	Size  uint32
	Path  *uint16
	File  uintptr
	Known uintptr
}

type trustData struct {
	Size         uint32
	Policy, SIP  uintptr
	UI, Revoke   uint32
	Choice       uint32
	File         *trustFile
	Action       uint32
	State, URL   uintptr
	Flags, UICtx uint32
	SigSettings  uintptr
}

var (
	sigMu    sync.Mutex
	sigCache = map[string]string{}
)

func signature(path string) string {
	st, err := os.Stat(path)
	if err != nil {
		return "unknown"
	}
	if within(path, os.Getenv("SystemRoot")) {
		return "system"
	}
	k := fmt.Sprint(key(path), st.ModTime().UnixNano(), st.Size())
	sigMu.Lock()
	defer sigMu.Unlock()
	if s, ok := sigCache[k]; ok {
		return s
	}
	f := trustFile{Path: w(path)}
	f.Size = uint32(unsafe.Sizeof(f))
	d := trustData{UI: 2, Choice: 1, File: &f, Action: 1, Flags: 0x1010}
	d.Size = uint32(unsafe.Sizeof(d))
	guid := syscall.GUID{Data1: 0xaac56b, Data2: 0xcd44, Data3: 0x11d0, Data4: [8]byte{0x8c, 0xc2, 0, 0xc0, 0x4f, 0xc2, 0x95, 0xee}}
	r, _, _ := pVerify.Call(^uintptr(0), uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(&d)))
	d.Action = 2
	pVerify.Call(^uintptr(0), uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(&d)))
	s := "invalid"
	switch uint32(r) {
	case 0:
		s = "valid"
	case 0x800B0100, 0x800B0001, 0x800B0003:
		s = "none"
	}
	sigCache[k] = s
	return s
}

type Conn struct {
	Name    string   `json:"name"`
	Path    string   `json:"path"`
	Sign    string   `json:"sign"`
	Remotes []string `json:"remotes"`
	Count   int      `json:"count"`
	Listen  []int    `json:"listen"`
	Blocked bool     `json:"blocked"`
	Risk    bool     `json:"risk"`
}

func tcpRows(family, row int, each func([]byte)) {
	size := uint32(1 << 16)
	for i := 0; i < 4; i++ {
		buf := make([]byte, size)
		r, _, _ := pTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), 5, 0)
		if r == 122 {
			size += 4096
			continue
		}
		if r != 0 {
			return
		}
		n := int(binary.LittleEndian.Uint32(buf))
		for j := 0; j < n && 4+(j+1)*row <= len(buf); j++ {
			each(buf[4+j*row : 4+(j+1)*row])
		}
		return
	}
}

func (g *Guard) connections() []Conn {
	group := map[string]*Conn{}
	cache := map[uint32]proc{}
	add := func(pid uint32, state uint32, remote netip.Addr, rport, lport int, local netip.Addr) {
		p, ok := cache[pid]
		if !ok {
			p, _ = inspectProc(pid)
			cache[pid] = p
		}
		if p.Path == "" || pid == uint32(os.Getpid()) {
			return
		}
		remote, local = remote.Unmap(), local.Unmap()
		out := state == 5 && !remote.IsLoopback()
		open := state == 2 && !local.IsLoopback()
		if !out && !open {
			return
		}
		c := group[key(p.Path)]
		if c == nil {
			c = &Conn{Name: p.Name, Path: p.Path, Remotes: []string{}, Listen: []int{}}
			group[key(p.Path)] = c
		}
		if out {
			c.Count++
			s := netip.AddrPortFrom(remote, uint16(rport)).String()
			dup := false
			for _, x := range c.Remotes {
				dup = dup || x == s
			}
			if !dup && len(c.Remotes) < 6 {
				c.Remotes = append(c.Remotes, s)
			}
		} else {
			dup := false
			for _, x := range c.Listen {
				dup = dup || x == lport
			}
			if !dup && len(c.Listen) < 8 {
				c.Listen = append(c.Listen, lport)
			}
		}
	}
	u := binary.LittleEndian.Uint32
	port := func(b []byte) int { return int(b[0])<<8 | int(b[1]) }
	tcpRows(2, 24, func(b []byte) {
		add(u(b[20:]), u(b), netip.AddrFrom4([4]byte(b[12:16])), port(b[16:]), port(b[8:]), netip.AddrFrom4([4]byte(b[4:8])))
	})
	tcpRows(23, 56, func(b []byte) {
		add(u(b[52:]), u(b[48:]), netip.AddrFrom16([16]byte(b[24:40])), port(b[44:]), port(b[20:]), netip.AddrFrom16([16]byte(b[0:16])))
	})
	out := []Conn{}
	g.store.mu.Lock()
	blocked := map[string]bool{}
	for k := range g.store.Firewall {
		blocked[k] = true
	}
	g.store.mu.Unlock()
	for k := range blocked {
		if group[k] == nil {
			group[k] = &Conn{Name: filepath.Base(k), Path: k, Remotes: []string{}, Listen: []int{}}
		}
	}
	for k, c := range group {
		c.Sign = signature(c.Path)
		c.Blocked = blocked[k]
		c.Risk = c.Sign != "valid" && c.Sign != "system" && suspectable(proc{PID: 9999, Name: c.Name, Path: c.Path})
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Risk != out[j].Risk {
			return out[i].Risk
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	g.mu.Lock()
	g.conns = out
	g.mu.Unlock()
	return out
}

func utf16Has(b []byte, words ...string) bool {
	l := bytes.ToLower(b)
	for _, x := range words {
		wide := []byte{}
		for _, c := range utf16.Encode([]rune(x)) {
			wide = append(wide, byte(c), byte(c>>8))
		}
		if bytes.Contains(l, []byte(x)) || bytes.Contains(l, wide) {
			return true
		}
	}
	return false
}

func removable() map[string]bool {
	out := map[string]bool{}
	mask, _, _ := kernel32.NewProc("GetLogicalDrives").Call()
	kind := kernel32.NewProc("GetDriveTypeW")
	for i := 2; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		if t, _, _ := kind.Call(uintptr(unsafe.Pointer(w(root)))); t == 2 {
			if _, err := os.ReadDir(root); err == nil {
				out[root] = true
			}
		}
	}
	return out
}

func (g *Guard) watchDrives() {
	seen := map[string]bool{}
	for {
		now := removable()
		g.mu.Lock()
		on := g.on && !g.closing
		g.mu.Unlock()
		if on {
			for d := range now {
				if !seen[d] {
					g.scanDrive(d)
				}
			}
			seen = now
		}
		time.Sleep(3 * time.Second)
	}
}

func (g *Guard) scanDrive(root string) {
	g.store.log("info", "偵測到隨身碟", "正在檢查 "+root, root)
	n, bad := 0, 0
	hold := func(p, why string) {
		h, _, size, err := hashFile(p)
		if err != nil {
			return
		}
		g.store.mu.Lock()
		allowed := g.store.Allowed[h]
		g.store.mu.Unlock()
		if allowed {
			return
		}
		bad++
		if err := g.store.quarantine(p, Verdict{"high", []string{why}, h, size}); err != nil {
			g.store.log("high", "隨身碟有危險檔案但無法隔離", why+"。請不要打開它", p)
			return
		}
		g.store.log("high", "已隔離隨身碟裡的危險檔案", why, p)
	}
	list, _ := os.ReadDir(root)
	folders := map[string]string{}
	for _, e := range list {
		if e.IsDir() {
			folders[strings.ToLower(e.Name())] = e.Name()
		}
	}
	for _, e := range list {
		p := filepath.Join(root, e.Name())
		if e.IsDir() {
			continue
		}
		low := strings.ToLower(e.Name())
		stem := strings.TrimSuffix(low, filepath.Ext(low))
		x := ext(low)
		if low == "autorun.inf" {
			b, _ := os.ReadFile(p)
			if l := bytes.ToLower(b); bytes.Contains(l, []byte("open")) || bytes.Contains(l, []byte("shellexecute")) || bytes.Contains(l, []byte(`shell\`)) {
				hold(p, "插入時會自動執行程式")
			}
			continue
		}
		dir, twin := folders[stem]
		if twin && (runExt[x] || x == "lnk") {
			hold(p, "假冒成資料夾「"+dir+"」，點開會執行程式")
			full := filepath.Join(root, dir)
			if a, err := syscall.GetFileAttributes(w(full)); err == nil && a&6 != 0 {
				syscall.SetFileAttributes(w(full), a&^6)
				g.store.log("info", "已還原被隱藏的資料夾", dir, full)
			}
			continue
		}
		if x == "lnk" {
			b, _ := os.ReadFile(p)
			if utf16Has(b, "cmd.exe", "powershell", "wscript", "cscript", "mshta", "rundll32") {
				hold(p, "捷徑會執行隱藏的指令")
			}
		}
	}
	filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if e.IsDir() {
			if skip(p + `\`) {
				return filepath.SkipDir
			}
			return nil
		}
		if n++; n > 50000 {
			return filepath.SkipAll
		}
		if i, err := e.Info(); err == nil && i.Mode().IsRegular() && g.inspect(p, i.Size()) == "high" {
			bad++
		}
		return nil
	})
	level, text := "info", "沒有發現危險檔案"
	if bad > 0 {
		level, text = "warn", fmt.Sprintf("處理了 %d 個危險檔案", bad)
	}
	g.store.log(level, "隨身碟檢查完成", fmt.Sprintf("%s 共 %d 個檔案，%s", root, n, text), root)
}
