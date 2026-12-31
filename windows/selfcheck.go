package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Check struct {
	Name   string `json:"name"`
	Result string `json:"result"`
	Detail string `json:"detail"`
}

var checkMu sync.Mutex

func probeChild(path string) {
	for i := 0; i < 400; i++ {
		os.WriteFile(path, []byte(fmt.Sprint(i)), 0o600)
		time.Sleep(50 * time.Millisecond)
	}
}

func (g *Guard) selfCheck() []Check {
	checkMu.Lock()
	defer checkMu.Unlock()
	out := []Check{}
	add := func(name string, ok bool, good, bad string) {
		c := Check{name, "ok", good}
		if !ok {
			c.Result, c.Detail = "fail", bad
		}
		out = append(out, c)
	}
	g.mu.Lock()
	on, baits, lost := g.on, len(g.canary), len(g.broken)
	g.mu.Unlock()
	add("資料夾監控", on && lost == 0 && len(g.dirs) > 0, fmt.Sprintf("%d 個資料夾", len(g.dirs)), "已暫停或中斷，請重新啟動程式")
	add("誘餌檔案", baits >= len(g.dirs)*2, fmt.Sprintf("%d 個", baits), "有資料夾無法寫入，可能被受控資料夾存取擋住")

	tag := newID()[:6]
	name := filepath.Join(g.dirs[0], "自我檢查-"+tag+".pdf.exe")
	caught := time.Duration(0)
	if os.WriteFile(name, []byte("MZ 自我檢查 "+tag), 0o644) == nil {
		began := time.Now()
		for time.Since(began) < 12*time.Second && caught == 0 {
			time.Sleep(200 * time.Millisecond)
			g.store.mu.Lock()
			id := ""
			for _, h := range g.store.Held {
				if h.Path == name {
					id = h.ID
				}
			}
			g.store.mu.Unlock()
			if id != "" {
				caught = time.Since(began)
				g.store.release(id, false)
			}
		}
		os.Remove(name)
	}
	add("偽裝檔案隔離", caught > 0, fmt.Sprintf("%.1f 秒內隔離", caught.Seconds()), "測試檔沒有被隔離，可能是防毒軟體先處理或監控沒有作用")

	probe := filepath.Join(g.store.dir, "probe")
	exe, _ := os.Executable()
	c := hidden(exe, "-probe", probe)
	if err := c.Start(); err != nil {
		add("凍結程式", false, "", "無法啟動測試程式")
	} else {
		time.Sleep(600 * time.Millisecond)
		p, _ := inspectProc(uint32(c.Process.Pid))
		line := commandLine(p.PID)
		read := func() string { b, _ := os.ReadFile(probe); return string(b) }
		froze := control(p.PID, p.Started, "suspend")
		time.Sleep(150 * time.Millisecond)
		a := read()
		time.Sleep(400 * time.Millisecond)
		b := read()
		control(p.PID, p.Started, "resume")
		time.Sleep(400 * time.Millisecond)
		d := read()
		add("凍結程式", froze && a == b && b != d, "可以凍結也可以恢復", "凍結沒有作用")
		add("辨識寫入檔案的程式", p.Writes > 0, "可以依寫入次數找出來源", "讀不到寫入次數，只能用啟動時間判斷")
		add("讀取程式指令", strings.Contains(line, "-probe"), "可以辨識可疑指令", "讀不到指令內容")
		c.Process.Kill()
		c.Wait()
		os.Remove(probe)
	}

	g.vault.mu.Lock()
	von, full := g.vault.On, g.vault.full
	g.vault.mu.Unlock()
	add("檔案備份", von && !full, "執行中", "已停止或空間不足")
	doc := filepath.Join(g.dirs[len(g.dirs)-1], "自我檢查-"+tag+".txt")
	text := "自我檢查 " + tag
	saved := false
	if von && os.WriteFile(doc, []byte(text), 0o644) == nil {
		g.vault.save(doc)
		os.Remove(doc)
		if g.vault.restore(doc) == nil {
			b, _ := os.ReadFile(doc)
			saved = string(b) == text
		}
	}
	os.Remove(doc)
	g.vault.forget(doc)
	add("檔案救回", saved, "刪除後可以還原", "無法從備份還原")

	trayMu.Lock()
	icon := tray.Wnd != 0
	trayMu.Unlock()
	add("通知圖示", icon, "已顯示在右下角", "沒有建立，危險通知不會跳出")
	if icon {
		notify("自我檢查", "看得到這則通知就代表正常")
	}
	st := readHarden()
	_, def := st["realtime"]
	add("讀取 Windows 防護", def, "可以讀取 Defender 狀態", "讀不到，可能使用其他防毒軟體")
	_, fw := st["firewall"]
	add("讀取防火牆", fw, "可以讀取", "讀不到防火牆狀態")
	look := lookupHost("malware.testcategory.com")
	add("惡意網址名單", look == "blocked", "測試網址判定為惡意", map[bool]string{true: "連不上查詢服務，可能被網路擋住", false: "查詢正常，但測試網址沒有被判定為惡意"}[look == "error"])
	_, err := leakRange("5BAA6")
	add("外洩密碼查詢", err == nil, "可以連線", "連不上查詢服務，可能被網路擋住")
	_, seen := reputation("3395856ce81f2b7382dee72602f798b642f14140")
	add("雲端病毒查詢", seen, "測試樣本判定為惡意", "查詢沒有結果，可能被網路擋住")
	res, uerr := fetchUpdate("update.json", 15*time.Second)
	if uerr == nil {
		var m Manifest
		if json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&m) != nil || !m.valid() {
			uerr = errors.New("更新資料的簽章不正確")
		}
		res.Body.Close()
	}
	add("自動更新", uerr == nil, "可以連線，簽章正確", fmt.Sprint(uerr))
	return out
}
