package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type Verdict struct {
	Level   string   `json:"level"`
	Reasons []string `json:"reasons"`
	Hash    string   `json:"hash"`
	Size    int64    `json:"size"`
}

const testHash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

var (
	baitExt    = set("pdf doc docx xls xlsx ppt pptx jpg jpeg png gif webp heic txt csv mp3 mp4 mov hwp odt")
	runExt     = set("exe scr com pif bat cmd msi ps1 vbs vbe js jse wsf wsh hta cpl lnk jar reg iso img")
	scriptExt  = set("bat cmd ps1 vbs vbe js jse wsf wsh hta reg lnk")
	partialExt = set("crdownload part partial tmp download opdownload")
)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, x := range strings.Fields(s) {
		m[x] = true
	}
	return m
}

func ext(name string) string {
	return strings.ToLower(strings.TrimPrefix(filepath.Ext(name), "."))
}

func fromInternet(path string) bool {
	b, err := os.ReadFile(path + ":Zone.Identifier")
	return err == nil && (bytes.Contains(b, []byte("ZoneId=3")) || bytes.Contains(b, []byte("ZoneId=4")))
}

func hashFile(path string) (string, []byte, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", nil, 0, err
	}
	defer f.Close()
	head := make([]byte, 4096)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	h := sha256.New()
	h.Write(head)
	rest, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), head, int64(n) + rest, err
}

func scanFile(path string) (Verdict, error) {
	v := Verdict{Level: "ok"}
	name := filepath.Base(path)
	hash, head, size, err := hashFile(path)
	if err != nil {
		return v, err
	}
	v.Hash, v.Size = hash, size
	raise := func(level, why string) {
		if level == "high" || v.Level == "ok" {
			v.Level = level
		}
		v.Reasons = append(v.Reasons, why)
	}
	e := ext(name)
	inner := ext(strings.TrimRight(strings.TrimSuffix(name, filepath.Ext(name)), " ."))
	program := bytes.HasPrefix(head, []byte("MZ"))
	if hash == testHash {
		raise("high", "符合防毒標準測試檔 EICAR")
	}
	if strings.ContainsAny(name, "\u202a\u202b\u202d\u202e\u2066\u2067\u2068") {
		raise("high", "檔名藏有反轉文字的字元，顯示的副檔名是假的")
	}
	if runExt[e] && baitExt[inner] {
		raise("high", "偽裝成 ."+inner+" 的 ."+e+" 檔案")
	}
	if program && baitExt[e] {
		raise("high", "副檔名是 ."+e+"，內容是 Windows 程式")
	}
	if bytes.HasPrefix(head, []byte("PK\x03\x04")) {
		inspectZip(path, e, raise)
	}
	if e == "lnk" && size < 1<<20 {
		if b, err := os.ReadFile(path); err == nil && utf16Has(b, "powershell", "mshta", "wscript", "cscript") && utf16Has(b, "http:", "https:", "-enc", "hidden") {
			raise("high", "捷徑會在背景執行網路上的指令")
		}
	}
	if scriptExt[e] && e != "lnk" && size < 4<<20 {
		if b, err := os.ReadFile(path); err == nil {
			if why := judgeScript(b); why != "" {
				if fromInternet(path) {
					raise("high", why)
				} else {
					raise("warn", why)
				}
			}
		}
	}
	if v.Level == "ok" && program && fromInternet(path) && !ownExe(path) {
		switch signature(path) {
		case "none":
			raise("warn", "從網路下載的程式沒有數位簽章，無法確認是誰製作的")
		case "invalid":
			raise("warn", "從網路下載的程式有數位簽章，但簽章無法信任，製作者名稱可能是假的")
		}
	}
	if v.Level == "ok" && scriptExt[e] && fromInternet(path) {
		raise("warn", "從網路下載的 ."+e+" 檔，打開就會執行指令")
	}
	return v, nil
}

func ownExe(path string) bool {
	exe, err := os.Executable()
	return err == nil && strings.EqualFold(filepath.Clean(path), filepath.Clean(exe))
}

func judgeScript(b []byte) string {
	fetch := utf16Has(b, "downloadstring", "downloadfile", "invoke-webrequest", "msxml2.xmlhttp", "winhttp.winhttprequest", "certutil -urlcache", "bitsadmin /transfer")
	run := utf16Has(b, "invoke-expression", "iex ", "iex(", "start-process", "wscript.shell", "shell.application", "shellexecute")
	switch {
	case utf16Has(b, "delete shadows", "shadowcopy delete", "recoveryenabled no"):
		return "指令碼會刪除 Windows 還原點"
	case utf16Has(b, "disablerealtimemonitoring $true", "disablerealtimemonitoring 1", "add-mppreference -exclusionpath"):
		return "指令碼會關閉或繞過防毒"
	case fetch && run:
		return "指令碼會下載檔案並直接執行"
	case utf16Has(b, "frombase64string") && run:
		return "指令碼藏有編碼過的內容並直接執行"
	}
	return ""
}

func inspectZip(path, e string, raise func(string, string)) {
	z, err := zip.OpenReader(path)
	if err != nil {
		return
	}
	defer z.Close()
	for i, f := range z.File {
		if i > 5000 {
			return
		}
		if f.Flags&1 != 0 && (runExt[ext(f.Name)] || ext(f.Name) == "iso") {
			raise("warn", "加密的壓縮檔裡有程式，防毒軟體無法檢查內容")
			return
		}
		n := filepath.Base(strings.ReplaceAll(f.Name, "\\", "/"))
		if strings.EqualFold(n, "vbaProject.bin") {
			if e == "docx" || e == "xlsx" || e == "pptx" {
				raise("high", "一般 Office 文件裡藏有巨集")
			} else {
				raise("warn", "文件含有巨集，不要按「啟用內容」")
			}
			return
		}
		in := ext(strings.TrimRight(strings.TrimSuffix(n, filepath.Ext(n)), " ."))
		if runExt[ext(n)] && baitExt[in] {
			raise("high", "壓縮檔裡有偽裝的程式："+n)
			return
		}
	}
}

var magics = map[string][]string{
	"pdf": {"%PDF"}, "png": {"\x89PNG"}, "jpg": {"\xff\xd8\xff"}, "jpeg": {"\xff\xd8\xff"},
	"docx": {"PK"}, "xlsx": {"PK"}, "pptx": {"PK"}, "zip": {"PK"},
	"doc": {"\xd0\xcf\x11\xe0"}, "xls": {"\xd0\xcf\x11\xe0"}, "ppt": {"\xd0\xcf\x11\xe0"},
}

func mayEncrypt(path string) bool {
	name := filepath.Base(path)
	return magics[ext(name)] != nil || magics[ext(strings.TrimSuffix(name, filepath.Ext(name)))] != nil
}

func looksEncrypted(path string) bool {
	name := filepath.Base(path)
	e := ext(name)
	inner := ext(strings.TrimSuffix(name, filepath.Ext(name)))
	if _, known := magics[e]; !known {
		if _, ok := magics[inner]; !ok || len(e) < 3 || partialExt[e] || runExt[e] || e == "bak" || e == "damaged" || e == "restore" {
			return false
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	if n < 16 {
		return false
	}
	for _, list := range magics {
		for _, m := range list {
			if bytes.HasPrefix(head[:n], []byte(m)) {
				return false
			}
		}
	}
	for _, m := range []string{"RIFF", "GIF8", "MZ", "BM", "II*", "MM\x00*", "Rar!", "7z"} {
		if bytes.HasPrefix(head[:n], []byte(m)) {
			return false
		}
	}
	if bytes.Equal(head[4:8], []byte("ftyp")) {
		return false
	}
	seen, high := map[byte]bool{}, 0
	for _, b := range head[:n] {
		seen[b] = true
		if b > 127 {
			high++
		}
	}
	return high > n/3 && len(seen) > min(n/4, 100)
}
