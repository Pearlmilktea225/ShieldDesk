package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"
)

type Export struct {
	Running bool   `json:"running"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Failed  int    `json:"failed"`
	Where   string `json:"where"`
	Error   string `json:"error"`
}

func exportDrives() []string {
	out := []string{}
	mask, _, _ := kernel32.NewProc("GetLogicalDrives").Call()
	kind := kernel32.NewProc("GetDriveTypeW")
	system := strings.ToUpper(os.Getenv("SystemDrive"))
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		letter := string(rune('A'+i)) + ":"
		t, _, _ := kind.Call(uintptr(unsafe.Pointer(w(letter + `\`))))
		if letter == system || t != 2 && t != 3 {
			continue
		}
		if _, err := os.ReadDir(letter + `\`); err == nil {
			out = append(out, letter)
		}
	}
	return out
}

func (g *Guard) export(drive string) error {
	ok := false
	for _, d := range exportDrives() {
		ok = ok || d == drive
	}
	if !ok {
		return errors.New("找不到這個磁碟，請重新接上")
	}
	if !g.backupOK() {
		return errors.New("剛偵測到攻擊，處理完再接上外接硬碟")
	}
	type item struct{ hash, path string }
	var list []item
	var need int64
	v := g.vault
	v.mu.Lock()
	for k, l := range v.Files {
		list = append(list, item{l[0].Hash, v.Names[k]})
		need += l[0].Size
	}
	v.mu.Unlock()
	if len(list) == 0 {
		return errors.New("還沒有備份可以匯出")
	}
	if freeSpace(drive+`\`) < uint64(need)+100<<20 {
		return errors.New("這個磁碟的空間不足")
	}
	g.mu.Lock()
	if g.out.Running {
		g.mu.Unlock()
		return errors.New("正在匯出")
	}
	root := filepath.Join(drive+`\`, "ShieldDesk備份", time.Now().Format("20060102-150405"))
	g.out = Export{Running: true, Total: len(list), Where: root}
	g.mu.Unlock()
	go func() {
		bad := 0
		for i, x := range list {
			if !g.backupOK() {
				g.mu.Lock()
				g.out.Running, g.out.Error = false, "匯出途中偵測到攻擊，已停止。請先拔除外接硬碟"
				g.mu.Unlock()
				g.store.log("high", "外接備份已停止", "請先拔除外接硬碟，再處理被凍結的程式", root)
				return
			}
			if copyVerified(v.blob(x.hash), filepath.Join(root, strings.Replace(x.path, ":", "", 1)), x.hash) != nil {
				bad++
			}
			g.mu.Lock()
			g.out.Done, g.out.Failed = i+1, bad
			g.mu.Unlock()
		}
		g.mu.Lock()
		g.out.Running = false
		g.mu.Unlock()
		level, text := "info", fmt.Sprintf("%d 個檔案已核對。安全移除後把硬碟拔掉", len(list)-bad)
		if bad > 0 {
			level, text = "warn", fmt.Sprintf("%d 個檔案已核對，%d 個失敗", len(list)-bad, bad)
		}
		g.store.log(level, "外接備份完成", text, root)
	}()
	return nil
}

func copyVerified(from, to, want string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	out, err := os.Create(to)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if c := out.Close(); err == nil {
		err = c
	}
	if err == nil {
		var f *os.File
		if f, err = os.Open(to); err == nil {
			h := sha256.New()
			_, err = io.Copy(h, f)
			f.Close()
			if err == nil && hex.EncodeToString(h.Sum(nil)) != want {
				err = errors.New("mismatch")
			}
		}
	}
	if err != nil {
		os.Remove(to)
	}
	return err
}
