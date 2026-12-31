package main

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type Tamper struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Detail string `json:"detail"`
	Level  string `json:"level"`
}

const (
	netKey  = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	rootKey = `Software\Microsoft\SystemCertificates\Root\Certificates`
	authKey = `Software\Microsoft\SystemCertificates\AuthRoot\Certificates`
)

var (
	plainHost  = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$`)
	guardHosts = regexp.MustCompile(`(^|\.)(windowsupdate\.com|update\.microsoft\.com|download\.microsoft\.com|definitionupdates\.microsoft\.com|wdcp\.microsoft\.com|www\.microsoft\.com|virustotal\.com|kaspersky\.com|avast\.com|avg\.com|eset\.com|cloudflare-dns\.com|malwarebytes\.com|bitdefender\.com|norton\.com|mcafee\.com|trendmicro\.com|avira\.com|github\.com)$`)
	usualRoot  = regexp.MustCompile(`(?i)microsoft|verisign|thawte|symantec|digicert`)
	localHosts = set("localhost localhost.localdomain ip6-localhost ip6-loopback host.docker.internal gateway.docker.internal kubernetes.docker.internal")
	advapi     = syscall.NewLazyDLL("advapi32.dll")
)

func hostsFile() string {
	return filepath.Join(os.Getenv("SystemRoot"), `System32\drivers\etc\hosts`)
}

func rootName(host string) string {
	p := strings.Split(host, ".")
	n := 2
	if len(p) > 2 && twoPart.MatchString(strings.Join(p[len(p)-2:], ".")) {
		n = 3
	}
	return strings.Join(p[max(0, len(p)-n):], ".")
}

func readHosts(text string) []Tamper {
	out, blocked := []Tamper{}, 0
	seen := map[string]bool{}
	self, _ := os.Hostname()
	self = strings.ToLower(self)
	for _, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(strings.ToLower(line))
		if len(f) < 2 {
			continue
		}
		dead := f[0] == "0.0.0.0" || f[0] == "::" || f[0] == "::1" || strings.HasPrefix(f[0], "127.")
		for _, h := range f[1:] {
			if localHosts[h] || h == f[0] || seen[h] || !strings.Contains(h, ".") && dead || self != "" && (h == self || strings.HasPrefix(h, self+".")) {
				continue
			}
			seen[h] = true
			brandName := ""
			for _, b := range brandList {
				if b.good.MatchString(rootName(h)) {
					brandName = b.name
				}
			}
			switch {
			case dead && guardHosts.MatchString(h):
				out = append(out, Tamper{"hosts:" + h, "hosts", h, "被設定成連不上。惡意程式常用這個方法阻止更新和防毒", "high"})
			case dead:
				blocked++
			case brandName != "" || guardHosts.MatchString(h):
				out = append(out, Tamper{"hosts:" + h, "hosts", h, "被轉到 " + f[0] + "，輸入正確網址也可能打開假網站", "high"})
			default:
				out = append(out, Tamper{"hosts:" + h, "hosts", h, "被指定到 " + f[0] + "。不是你或公司設定的就要移除", "warn"})
			}
		}
	}
	if blocked > 0 {
		out = append(out, Tamper{"blocklist", "note", "hosts 封鎖清單", "有 " + strconv.Itoa(blocked) + " 個網站被設定成連不上，通常是擋廣告的清單", "ok"})
	}
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

func regBytes(root syscall.Handle, path, name string) ([]byte, uint32) {
	var h syscall.Handle
	if syscall.RegOpenKeyEx(root, w(path), 0, syscall.KEY_READ|0x100, &h) != nil {
		return nil, 0
	}
	defer syscall.RegCloseKey(h)
	var kind, n uint32
	if syscall.RegQueryValueEx(h, w(name), nil, &kind, nil, &n) != nil || n == 0 || n > 1<<20 {
		return nil, 0
	}
	b := make([]byte, n)
	if syscall.RegQueryValueEx(h, w(name), nil, &kind, &b[0], &n) != nil {
		return nil, 0
	}
	return b[:n], kind
}

func regText(root syscall.Handle, path, name string) string {
	b, kind := regBytes(root, path, name)
	if kind != 1 && kind != 2 || len(b) < 2 {
		return ""
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return syscall.UTF16ToString(u)
}

func readProxy() []Tamper {
	out := []Tamper{}
	on, _ := regBytes(syscall.HKEY_CURRENT_USER, netKey, "ProxyEnable")
	server := regText(syscall.HKEY_CURRENT_USER, netKey, "ProxyServer")
	if len(on) == 4 && on[0] == 1 && server != "" {
		why := "所有瀏覽都會經過這台電腦以外的伺服器。不是學校、公司或你自己設定的就要移除"
		if strings.Contains(server, "127.0.0.1") || strings.Contains(server, "localhost") {
			why = "所有瀏覽都會經過這台電腦上的另一個程式。使用 VPN、除錯或擋廣告工具時是正常的"
		}
		out = append(out, Tamper{"proxy:" + server, "proxy", "代理伺服器 " + server, why, "warn"})
	}
	if u := regText(syscall.HKEY_CURRENT_USER, netKey, "AutoConfigURL"); u != "" {
		out = append(out, Tamper{"script:" + u, "script", "代理設定指令碼 " + u, "由這個網址決定瀏覽要經過哪裡。不是學校或公司設定的就要移除", "warn"})
	}
	return out
}

func certIn(blob []byte) *x509.Certificate {
	for len(blob) >= 12 {
		id, n := binary.LittleEndian.Uint32(blob), int(binary.LittleEndian.Uint32(blob[8:]))
		if n < 0 || n > len(blob)-12 {
			return nil
		}
		if id == 32 {
			c, _ := x509.ParseCertificate(blob[12 : 12+n])
			return c
		}
		blob = blob[12+n:]
	}
	return nil
}

func subKeys(root syscall.Handle, path string) []string {
	var h syscall.Handle
	if syscall.RegOpenKeyEx(root, w(path), 0, syscall.KEY_READ, &h) != nil {
		return nil
	}
	defer syscall.RegCloseKey(h)
	out := []string{}
	for i := uint32(0); ; i++ {
		name := make([]uint16, 256)
		n := uint32(len(name))
		if syscall.RegEnumKeyEx(h, i, &name[0], &n, nil, nil, nil, nil) != nil {
			return out
		}
		out = append(out, syscall.UTF16ToString(name))
	}
}

type rootCert struct {
	print, name string
	known       bool
}

func rootsIn(root syscall.Handle, path string) []rootCert {
	out := []rootCert{}
	for _, print := range subKeys(root, path) {
		b, _ := regBytes(root, path+`\`+print, "Blob")
		c := certIn(b)
		if c == nil {
			continue
		}
		sum := sha1.Sum(c.Raw)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), print) {
			continue
		}
		name := c.Subject.CommonName
		if name == "" && len(c.Subject.OrganizationalUnit) > 0 {
			name = c.Subject.OrganizationalUnit[0]
		}
		if name == "" && len(c.Subject.Organization) > 0 {
			name = c.Subject.Organization[0]
		}
		if name == "" {
			name = print[:12]
		}
		out = append(out, rootCert{strings.ToUpper(print), name, usualRoot.MatchString(c.Subject.String())})
	}
	return out
}

func (g *Guard) readRoots() []Tamper {
	out := []Tamper{}
	why := "。持有它的人可以假冒任何加密網站。不是開發工具、學校或公司安裝的就要移除"
	for _, c := range rootsIn(syscall.HKEY_CURRENT_USER, rootKey) {
		out = append(out, Tamper{"root:" + c.print, "root", "根憑證 " + c.name, "只有這個使用者帳號信任" + why, "warn"})
	}
	official := map[string]bool{}
	for _, k := range subKeys(syscall.HKEY_LOCAL_MACHINE, authKey) {
		official[strings.ToUpper(k)] = true
	}
	list := rootsIn(syscall.HKEY_LOCAL_MACHINE, rootKey)
	s := g.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Roots == nil && len(list) > 0 {
		s.Roots, s.dirty = map[string]bool{}, true
		other := 0
		for _, c := range list {
			if !c.known && !official[c.print] {
				other++
			}
		}
		for _, c := range list {
			if c.known || other > 5 {
				s.Roots[c.print] = true
			}
		}
	}
	for _, c := range list {
		if !s.Roots[c.print] && !official[c.print] {
			out = append(out, Tamper{"machine:" + c.print, "machine", "根憑證 " + c.name, "整台電腦都信任" + why, "warn"})
		}
	}
	return out
}

func (g *Guard) tampers() []Tamper {
	b, _ := os.ReadFile(hostsFile())
	out := append(append(readHosts(string(b)), readProxy()...), g.readRoots()...)
	order := map[string]int{"high": 0, "warn": 1, "ok": 2}
	sort.SliceStable(out, func(i, j int) bool { return order[out[i].Level] < order[out[j].Level] })
	return out
}

func (g *Guard) watchTamper() {
	for ; ; time.Sleep(20 * time.Second) {
		list, now := g.tampers(), map[string]bool{}
		for _, t := range list {
			now[t.ID] = true
		}
		s := g.store
		s.mu.Lock()
		old := s.Tampers
		same := old != nil && len(old) == len(now)
		for k := range now {
			same = same && old[k]
		}
		if !same {
			s.Tampers, s.dirty = now, true
		}
		s.mu.Unlock()
		if same {
			continue
		}
		title := map[string]string{"hosts": "網站位址被竄改", "proxy": "代理伺服器被更改", "script": "代理設定被更改", "root": "新增了根憑證", "machine": "新增了根憑證"}
		fresh := 0
		for _, t := range list {
			if old[t.ID] || t.Level == "ok" || old == nil && t.Level != "high" {
				continue
			}
			if t.Kind == "hosts" {
				if fresh++; fresh > 5 {
					continue
				}
			}
			level := t.Level
			if t.Kind != "hosts" {
				level = "high"
			}
			s.log(level, title[t.Kind], t.Name+"："+t.Detail+"。到「竄改檢查」處理", "")
		}
	}
}

func setReg(path, name string, value uint32) error {
	var h syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, w(path), 0, 0x2, &h) != nil {
		return errors.New("無法更改設定")
	}
	defer syscall.RegCloseKey(h)
	if r, _, _ := advapi.NewProc("RegSetValueExW").Call(uintptr(h), uintptr(unsafe.Pointer(w(name))), 0, 4, uintptr(unsafe.Pointer(&value)), 4); r != 0 {
		return errors.New("無法更改設定")
	}
	return nil
}

func refreshProxy() {
	set := syscall.NewLazyDLL("wininet.dll").NewProc("InternetSetOptionW")
	set.Call(0, 39, 0, 0)
	set.Call(0, 37, 0, 0)
}

func (g *Guard) undoTamper(id string) error {
	var item *Tamper
	for _, t := range g.tampers() {
		if t.ID == id {
			item = &t
			break
		}
	}
	if item == nil || item.Kind == "note" {
		return errors.New("這個項目已經不存在")
	}
	var err error
	switch item.Kind {
	case "hosts":
		if !plainHost.MatchString(item.Name) {
			return errors.New("名稱含有特殊字元，請手動編輯 hosts 檔案")
		}
		err = elevated("$p=$env:SystemRoot+'\\System32\\drivers\\etc\\hosts'; $e=[Text.Encoding]::Default; Copy-Item $p ($p+'.shielddesk') -Force; $l=@([IO.File]::ReadAllLines($p,$e) | ForEach-Object { if ((($_ -split '#')[0].Trim() -split '\\s+' | Select-Object -Skip 1) -contains '" + item.Name + "') { '# '+$_ } else { $_ } }); (Get-Item $p).IsReadOnly=$false; [IO.File]::WriteAllLines($p,[string[]]$l,$e); Clear-DnsClientCache")
	case "proxy":
		err = setReg(netKey, "ProxyEnable", 0)
		refreshProxy()
	case "script":
		var h syscall.Handle
		if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, w(netKey), 0, 0x2, &h) != nil {
			return errors.New("無法更改設定")
		}
		if r, _, _ := advapi.NewProc("RegDeleteValueW").Call(uintptr(h), uintptr(unsafe.Pointer(w("AutoConfigURL")))); r != 0 {
			err = errors.New("無法更改設定")
		}
		syscall.RegCloseKey(h)
		refreshProxy()
	case "machine":
		err = elevated("Remove-Item -Path 'HKLM:\\" + rootKey + "\\" + strings.TrimPrefix(id, "machine:") + "' -Recurse -Force")
	case "root":
		if r, _, _ := advapi.NewProc("RegDeleteTreeW").Call(uintptr(syscall.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(w(rootKey+`\`+strings.TrimPrefix(id, "root:"))))); r != 0 {
			err = errors.New("無法移除憑證")
		}
	}
	if err != nil {
		return err
	}
	for _, t := range g.tampers() {
		if t.ID == id {
			return errors.New("設定又被改回來，可能有程式正在控制。先掃描電腦，再檢查開機啟動項目")
		}
	}
	g.store.log("info", "已移除竄改的設定", item.Name, "")
	return nil
}
