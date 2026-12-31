package main

import (
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var reportNames = [][3]string{
	{"realtime", "即時防毒", ""}, {"sigage", "病毒碼", "3"}, {"updatedays", "Windows 更新", "35"}, {"firewall", "防火牆", ""},
	{"rdp", "遠端桌面關閉", ""}, {"smb1", "舊版檔案共用 SMB1 關閉", ""}, {"uac", "系統管理員權限詢問", ""}, {"autologin", "登入時需要密碼", ""}, {"guest", "來賓帳號關閉", ""},
	{"dns", "惡意網址過濾", ""}, {"net", "網路保護", ""}, {"cfa", "受控資料夾存取", ""}, {"pua", "封鎖可能不需要的程式", ""}, {"ext", "顯示副檔名", ""}}

func (s *server) report() error {
	s.hmu.Lock()
	if s.harden == nil {
		s.setHarden(readHarden())
	}
	now := map[string]any{}
	for k, v := range s.harden {
		now[k] = v
	}
	s.hmu.Unlock()
	var b strings.Builder
	row := func(level string, cells ...string) {
		b.WriteString("<tr>")
		for i, c := range cells {
			class := ""
			if i == 1 && level != "" {
				class = ` class="` + level + `"`
			}
			b.WriteString("<td" + class + ">" + html.EscapeString(c) + "</td>")
		}
		b.WriteString("</tr>")
	}
	table := func(title string, heads ...string) {
		b.WriteString("<h2>" + title + "</h2><table><tr>")
		for _, h := range heads {
			b.WriteString("<th>" + h + "</th>")
		}
		b.WriteString("</tr>")
	}
	good, total := 0, 0
	table("系統防護", "項目", "狀態")
	for _, n := range reportNames {
		v, ok := now[n[0]]
		if !ok {
			row("", n[1], "無法讀取")
			continue
		}
		total++
		fine, text := false, "未達標"
		switch t := v.(type) {
		case bool:
			fine = t
		case float64:
			fine = n[2] == "3" && t <= 3 || n[2] == "35" && t <= 35
			text = fmt.Sprintf("%d 天前更新", int(t))
		}
		if fine {
			good++
			if _, days := v.(float64); !days {
				text = "正常"
			}
			row("ok", n[1], text)
		} else {
			row("warn", n[1], text)
		}
	}
	b.WriteString("</table>")
	level := map[string]string{"high": "危險", "warn": "留意", "ok": "一般"}
	table("被更改的網路設定", "項目", "等級", "說明")
	list := s.guard.tampers()
	for _, t := range list {
		row(t.Level, t.Name, level[t.Level], t.Detail)
	}
	if len(list) == 0 {
		row("", "沒有發現", "", "")
	}
	b.WriteString("</table>")
	table("需要留意的開機啟動項目", "程式", "簽章", "位置")
	n := 0
	for _, x := range s.guard.startList() {
		if x.On && (x.Sign == "none" || x.Sign == "invalid") && x.Name != "ShieldDesk" {
			n++
			row("warn", x.Name, map[string]string{"none": "沒有簽章", "invalid": "無法信任"}[x.Sign], x.Where)
		}
	}
	if n == 0 {
		row("", "沒有發現", "", "")
	}
	b.WriteString("</table>")
	table("需要留意的瀏覽器擴充功能", "名稱", "等級", "權限")
	n = 0
	for _, x := range extensions() {
		if x.Level != "ok" {
			n++
			row(x.Level, x.Name+"（"+x.Browser+"）", level[x.Level], strings.Join(x.Powers, "、"))
		}
	}
	if n == 0 {
		row("", "沒有發現", "", "")
	}
	b.WriteString("</table>")
	table("最近 30 天的危險事件", "時間", "事件", "說明")
	n = 0
	s.store.mu.Lock()
	events := append([]Event{}, s.store.Events...)
	scanned, blocked := s.store.Scanned, s.store.Blocked
	s.store.mu.Unlock()
	for _, e := range events {
		if e.Level == "high" && time.Since(time.UnixMilli(e.Time)) < 30*24*time.Hour && !strings.HasPrefix(e.Title, "演練") && n < 100 {
			n++
			row("high", time.UnixMilli(e.Time).Format("2006/01/02 15:04"), e.Title, e.Detail)
		}
	}
	if n == 0 {
		row("", "沒有危險事件", "", "")
	}
	b.WriteString("</table>")
	host, _ := os.Hostname()
	page := `<!DOCTYPE html><html lang="zh-Hant"><meta charset="utf-8"><title>資安報告</title><style>body{font:14px/1.6 "Microsoft JhengHei UI","Noto Sans TC",sans-serif;max-width:800px;margin:40px auto;padding:0 20px;color:#1c2127}h1{font-size:22px;margin:0}h2{font-size:16px;margin:28px 0 8px}p{margin:4px 0;color:#59636e}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 12px 7px 0;border-bottom:1px solid #d9dee3;vertical-align:top;overflow-wrap:anywhere}th{font-weight:400;color:#59636e}.ok{color:#1a7f37}.warn{color:#8a5a00}.high{color:#b42318}@media print{body{margin:0}tr{break-inside:avoid}}</style><h1>資安報告</h1>` +
		"<p>" + html.EscapeString(host) + "　" + time.Now().Format("2006/01/02 15:04") + "</p>" +
		fmt.Sprintf("<p>系統防護 %d 項中有 %d 項達標。累計檢查 %d 個檔案，攔截 %d 個。</p>", total, good, scanned, blocked) +
		b.String() + "<p style=\"margin-top:28px\">由資安防護台 " + version + " 產生。珍奶，哥布林商人工作室。</p></html>"
	dir := knownFolder(syscall.GUID{Data1: 0xB4BFCC3A, Data2: 0xDB2C, Data3: 0x424C, Data4: [8]byte{0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41}})
	if dir == "" {
		return errors.New("找不到桌面資料夾")
	}
	path := filepath.Join(dir, "資安報告 "+time.Now().Format("2006-01-02 150405")+".html")
	if os.WriteFile(path, []byte(page), 0o600) != nil {
		return errors.New("無法寫入桌面，可能被受控資料夾存取擋下")
	}
	s.store.log("info", "已產生資安報告", "可以用瀏覽器打開後列印或另存 PDF", path)
	return hidden("rundll32", "url.dll,FileProtocolHandler", path).Start()
}
