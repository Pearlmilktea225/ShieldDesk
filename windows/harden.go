package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const readScript = `$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$s=Get-MpComputerStatus;$p=Get-MpPreference
$f=@(Get-NetFirewallProfile|Where-Object{$_.Enabled -ne 1 -and "$($_.Enabled)" -ne 'True'}).Count
$fa=@(Get-NetFirewallProfile).Count
$u=(New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate
$o=@{}
if($s){$o.realtime=[bool]$s.RealTimeProtectionEnabled;$o.sigage=[int]$s.AntivirusSignatureAge}
if($p){$o.cfa=[int]$p.EnableControlledFolderAccess -eq 1;$o.pua=[int]$p.PUAProtection -eq 1;$o.net=[int]$p.EnableNetworkProtection -eq 1}
if($fa){$o.firewall=$f -eq 0}
if($u -and $u.Year -gt 2000){$o.updatedays=[int]((Get-Date).ToUniversalTime()-$u).TotalDays}
$h=(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced').HideFileExt
$o.ext=$h -eq 0
$g=Get-LocalUser|Where-Object{$_.SID.Value -like 'S-1-5-21-*-501'}
if($g){$o.guest=-not $g.Enabled}
$o|ConvertTo-Json -Compress`

const (
	policyKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	logonKey  = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
)

func readHarden() map[string]any {
	out := map[string]any{}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := hidden("powershell", "-NoProfile", "-NonInteractive", "-Command", readScript)
	go func() {
		<-ctx.Done()
		if ctx.Err() == context.DeadlineExceeded && c.Process != nil {
			c.Process.Kill()
		}
	}()
	if b, err := c.Output(); err == nil {
		json.Unmarshal(b, &out)
	}
	number := func(path, name string) (uint32, bool) {
		b, kind := regBytes(syscall.HKEY_LOCAL_MACHINE, path, name)
		if kind != 4 || len(b) != 4 {
			return 0, false
		}
		return binary.LittleEndian.Uint32(b), true
	}
	if v, ok := number(`SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections"); ok {
		out["rdp"] = v == 1
	}
	if v, ok := number(policyKey, "EnableLUA"); ok {
		ask, set := number(policyKey, "ConsentPromptBehaviorAdmin")
		out["uac"] = v == 1 && (!set || ask != 0)
	}
	if v, ok := number(`SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1"); ok {
		out["smb1"] = v == 0
	} else {
		_, driver := number(`SYSTEM\CurrentControlSet\Services\mrxsmb10`, "Start")
		out["smb1"] = !driver
	}
	out["autologin"] = regText(syscall.HKEY_LOCAL_MACHINE, logonKey, "AutoAdminLogon") != "1"
	if on, known := filterActive(); known {
		out["dns"] = on
	}
	return out
}

func dnsAddress(name string) (string, bool) {
	var r *syscall.DNSRecord
	if syscall.DnsQuery(name, syscall.DNS_TYPE_A, 0x8, nil, &r, nil) != nil || r == nil {
		return "", false
	}
	defer syscall.DnsRecordListFree(r, 1)
	for x := r; x != nil; x = x.Next {
		if x.Type == syscall.DNS_TYPE_A && x.Length >= 4 {
			return net.IPv4(x.Data[0], x.Data[1], x.Data[2], x.Data[3]).String(), true
		}
	}
	return "", false
}

func filterActive() (bool, bool) {
	if _, ok := dnsAddress("one.one.one.one"); !ok {
		return false, false
	}
	ip, ok := dnsAddress("malware.testcategory.com")
	return ok && ip == "0.0.0.0", true
}

func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func unsafePath(s string) bool {
	return s == "" || strings.ContainsAny(s, "\u2018\u2019\u201a\u201b\u201c\u201d\u201e\"\r\n`")
}

func elevated(script string) error {
	cmd := "$ErrorActionPreference='Stop'; $p = Start-Process powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-Command'," + quote("$ErrorActionPreference='Stop'; "+script) + "; exit $p.ExitCode"
	if hidden("powershell", "-NoProfile", "-NonInteractive", "-Command", cmd).Run() != nil {
		return errors.New("設定沒有變更。可能是沒有允許系統管理員權限，或被管理員原則限制")
	}
	return nil
}

func (g *Guard) isolate(on bool) error {
	script := "Get-NetAdapter -Physical | Where-Object Status -eq Up | Disable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue"
	if !on {
		script = "Get-NetAdapter -Physical | Where-Object Status -eq Disabled | Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue"
	}
	if err := elevated(script); err != nil {
		return err
	}
	g.store.mu.Lock()
	g.store.Isolated, g.store.dirty = on, true
	g.store.mu.Unlock()
	if on {
		g.store.log("warn", "已緊急斷網", "所有實體網路卡已停用", "")
	} else {
		g.store.log("info", "已恢復網路", "", "")
	}
	return nil
}

func (g *Guard) firewall(path string, on bool) error {
	k := key(path)
	g.store.mu.Lock()
	rule := g.store.Firewall[k]
	g.store.mu.Unlock()
	if on {
		known := false
		g.mu.Lock()
		for _, c := range g.conns {
			known = known || key(c.Path) == k
		}
		g.mu.Unlock()
		if !known || rule != "" || unsafePath(path) {
			return errors.New("無法封鎖這個程式")
		}
		rule = "ShieldDesk-" + newID()
		if err := elevated("New-NetFirewallRule -Name " + rule + " -DisplayName " + rule + " -Direction Outbound -Action Block -Program " + quote(path)); err != nil {
			return err
		}
	} else {
		if rule == "" {
			return errors.New("這個程式沒有被封鎖")
		}
		if err := elevated("Remove-NetFirewallRule -Name " + rule); err != nil {
			return err
		}
	}
	g.store.mu.Lock()
	if on {
		g.store.Firewall[k] = rule
	} else {
		delete(g.store.Firewall, k)
	}
	g.store.dirty = true
	g.store.mu.Unlock()
	if on {
		g.store.log("info", "已封鎖程式連線", filepath.Base(path), path)
	} else {
		g.store.log("info", "已解除連線封鎖", filepath.Base(path), path)
	}
	return nil
}

var leakBase = "https://api.pwnedpasswords.com/range/"

func leakRange(prefix string) (string, error) {
	if len(prefix) != 5 || strings.Trim(prefix, "0123456789ABCDEF") != "" {
		return "", errors.New("格式錯誤")
	}
	r, err := http.NewRequest("GET", leakBase+prefix, nil)
	if err != nil {
		return "", err
	}
	r.Header.Set("Add-Padding", "true")
	r.Header.Set("User-Agent", "ShieldDesk")
	res, err := (&http.Client{Timeout: 10 * time.Second}).Do(r)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil || res.StatusCode != 200 {
		return "", errors.New("查詢失敗")
	}
	return string(b), nil
}

func fixes() map[string][2]string {
	exe, _ := os.Executable()
	q := quote(exe)
	each := "$n = 0; foreach ($i in @((Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue).ifIndex | Sort-Object -Unique)) { try { Set-DnsClientServerAddress -InterfaceIndex $i "
	done := " -ErrorAction Stop; $n++ } catch { } }; if ($n -eq 0) { exit 1 }; Clear-DnsClientCache"
	return map[string][2]string{
		"realtime":  {"Set-MpPreference -DisableRealtimeMonitoring $false", ""},
		"sigage":    {"Update-MpSignature", ""},
		"firewall":  {"Set-NetFirewallProfile -All -Enabled True", ""},
		"cfa":       {"Add-MpPreference -ControlledFolderAccessAllowedApplications " + q + "; Set-MpPreference -EnableControlledFolderAccess Enabled", "Set-MpPreference -EnableControlledFolderAccess Disabled"},
		"pua":       {"Set-MpPreference -PUAProtection Enabled", "Set-MpPreference -PUAProtection Disabled"},
		"net":       {"Set-MpPreference -EnableNetworkProtection Enabled", "Set-MpPreference -EnableNetworkProtection Disabled"},
		"rdp":       {"Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1", "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 0"},
		"smb1":      {"Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force", ""},
		"uac":       {"$k='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'; Set-ItemProperty -Path $k -Name EnableLUA -Value 1; Set-ItemProperty -Path $k -Name ConsentPromptBehaviorAdmin -Value 5", ""},
		"autologin": {"$k='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'; Set-ItemProperty -Path $k -Name AutoAdminLogon -Value '0'; Remove-ItemProperty -Path $k -Name DefaultPassword -ErrorAction SilentlyContinue", ""},
		"guest":     {"Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' } | Disable-LocalUser", ""},
		"dns":       {each + "-ServerAddresses 1.1.1.2,1.0.0.2,2606:4700:4700::1112,2606:4700:4700::1002" + done, each + "-ResetServerAddresses" + done},
	}
}

func applyFix(id string, on bool) error {
	if id == "updatedays" {
		return hidden("rundll32", "url.dll,FileProtocolHandler", "ms-settings:windowsupdate").Start()
	}
	if id == "startup" {
		return hidden("rundll32", "url.dll,FileProtocolHandler", "ms-settings:startupapps").Start()
	}
	if id == "ext" {
		v := "1"
		if on {
			v = "0"
		}
		return hidden("reg", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced`, "/v", "HideFileExt", "/t", "REG_DWORD", "/d", v, "/f").Run()
	}
	f, ok := fixes()[id]
	i := 1
	if on {
		i = 0
	}
	if !ok || f[i] == "" {
		return errors.New("沒有這個設定")
	}
	if id == "cfa" && on && unsafePath(exePath()) {
		return errors.New("請把程式移到名稱簡單的資料夾再試")
	}
	return elevated(f[i])
}

func exePath() string {
	p, _ := os.Executable()
	return p
}

var lookupBase = "https://security.cloudflare-dns.com/dns-query"

func lookupHost(host string) string {
	c := http.Client{Timeout: 8 * time.Second}
	r, err := http.NewRequest("GET", lookupBase+"?type=A&name="+url.QueryEscape(host), nil)
	if err != nil {
		return "error"
	}
	r.Header.Set("Accept", "application/dns-json")
	res, err := c.Do(r)
	if err != nil {
		return "error"
	}
	defer res.Body.Close()
	var a struct {
		Status int
		Answer []struct{ Data string }
	}
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&a) != nil {
		return "error"
	}
	for _, x := range a.Answer {
		if x.Data == "0.0.0.0" {
			return "blocked"
		}
	}
	if a.Status == 3 {
		return "missing"
	}
	if a.Status != 0 {
		return "error"
	}
	return "clear"
}

var hardenNames = map[string]string{"realtime": "即時防毒", "firewall": "防火牆", "cfa": "受控資料夾存取", "net": "網路保護", "pua": "封鎖可能不需要的程式", "dns": "惡意網址過濾", "uac": "系統管理員權限詢問"}

func turnedOff(old, now map[string]any) []string {
	out := []string{}
	for _, k := range []string{"realtime", "firewall", "cfa", "net", "pua", "uac", "rdp"} {
		a, ok1 := old[k].(bool)
		b, ok2 := now[k].(bool)
		if ok1 && ok2 && a && !b {
			out = append(out, k)
		}
	}
	return out
}

func (s *server) setHarden(now map[string]any) {
	old := s.harden
	s.harden = now
	for _, k := range turnedOff(old, now) {
		level := "warn"
		if k == "realtime" || k == "firewall" {
			level = "high"
		}
		if k == "rdp" {
			s.store.log("high", "遠端桌面被開啟了", "別人知道帳號密碼就能從網路操作這台電腦。不是你開的就到「系統防護」關閉，並更換 Windows 密碼", "")
			continue
		}
		s.store.log(level, hardenNames[k]+"被關閉了", "木馬常會先關閉防護。不是你關的就立刻到「系統防護」重新開啟，並掃描電腦", "")
	}
}

func (g *Guard) watchHarden(s *server) {
	for range time.Tick(15 * time.Minute) {
		now := readHarden()
		if len(now) < 3 {
			continue
		}
		s.hmu.Lock()
		s.setHarden(now)
		s.hmu.Unlock()
	}
}
