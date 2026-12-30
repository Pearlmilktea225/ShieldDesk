package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const updateKey = "AGD6JPG+OQSrEWjBzL8ZLhmVC6YwEjVb0AxA981RyNk="

var updateBase = "https://github.com/Pearlmilktea225/ShieldDesk/releases/latest/download/"

type Manifest struct {
	Version   string `json:"version"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

type Updater struct {
	mu      sync.Mutex
	work    sync.Mutex
	s       *server
	latest  string
	checked int64
	state   string
	fault   string
	next    *Manifest
}

func newer(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	if len(x) != 3 || len(y) != 3 {
		return false
	}
	for i := range x {
		m, e1 := strconv.ParseUint(x[i], 10, 31)
		n, e2 := strconv.ParseUint(y[i], 10, 31)
		if e1 != nil || e2 != nil {
			return false
		}
		if m != n {
			return m > n
		}
	}
	return false
}

func (m *Manifest) valid() bool {
	pub, err := base64.StdEncoding.DecodeString(updateKey)
	sig, err2 := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || m.Size < 1<<20 || m.Size > 200<<20 || len(m.SHA256) != 64 {
		return false
	}
	text := fmt.Sprintf("ShieldDesk-update\n%s\n%d\n%s", m.Version, m.Size, m.SHA256)
	return ed25519.Verify(pub, []byte(text), sig)
}

func fetchUpdate(name string, wait time.Duration) (*http.Response, error) {
	r, err := http.NewRequest("GET", updateBase+name, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("User-Agent", "ShieldDesk/"+version)
	c := http.Client{Timeout: wait, CheckRedirect: func(q *http.Request, via []*http.Request) error {
		if len(via) > 5 || strings.HasPrefix(updateBase, "https:") && q.URL.Scheme != "https" {
			return errors.New("redirect")
		}
		return nil
	}}
	res, err := c.Do(r)
	if err != nil {
		return nil, errors.New("連不上更新伺服器")
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		return nil, errors.New("找不到更新資料")
	}
	return res, nil
}

func (u *Updater) set(state, fault string) {
	u.mu.Lock()
	u.state, u.fault = state, fault
	u.mu.Unlock()
}

func (u *Updater) check() error {
	u.work.Lock()
	defer u.work.Unlock()
	u.set("checking", "")
	err := func() error {
		res, err := fetchUpdate("update.json", 20*time.Second)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		var m Manifest
		if json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&m) != nil {
			return errors.New("更新資料格式錯誤")
		}
		if !m.valid() {
			return errors.New("更新的簽章不正確，已拒絕")
		}
		u.mu.Lock()
		u.latest, u.checked, u.next = m.Version, time.Now().UnixMilli(), nil
		if newer(m.Version, version) {
			u.next = &m
		}
		u.mu.Unlock()
		return nil
	}()
	if err != nil {
		u.set("", err.Error())
		return err
	}
	u.set("", "")
	return nil
}

func (u *Updater) quiet() error {
	g := u.s.guard
	g.mu.Lock()
	busy := len(g.frozen) > 0 || g.drill.Running || g.busy || g.out.Running || time.Since(g.attacked) < 5*time.Minute
	g.mu.Unlock()
	u.s.class.mu.Lock()
	busy = busy || u.s.class.role != ""
	u.s.class.mu.Unlock()
	if busy {
		return errors.New("目前有工作或群組進行中，結束後再更新")
	}
	return nil
}

func fileMatches(path string, m *Manifest) bool {
	h, _, n, err := hashFile(path)
	return err == nil && n == m.Size && h == m.SHA256
}

func (u *Updater) download(m *Manifest, to string) error {
	if fileMatches(to, m) {
		return nil
	}
	res, err := fetchUpdate("ShieldDesk.exe", 15*time.Minute)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	f, err := os.Create(to)
	if err != nil {
		return errors.New("程式所在的資料夾無法寫入，請移到其他資料夾")
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(res.Body, m.Size+1))
	if err == nil {
		err = f.Sync()
	}
	if c := f.Close(); err == nil {
		err = c
	}
	if err != nil {
		os.Remove(to)
		return errors.New("下載中斷，稍後會再試")
	}
	if n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		os.Remove(to)
		return errors.New("下載的檔案和簽章不符，已刪除")
	}
	return nil
}

func (u *Updater) install(show bool) error {
	u.work.Lock()
	defer u.work.Unlock()
	u.mu.Lock()
	m := u.next
	u.mu.Unlock()
	if m == nil {
		return errors.New("目前已經是最新版本")
	}
	if err := u.quiet(); err != nil {
		return err
	}
	err := u.replace(m, show)
	if err != nil {
		u.set("", err.Error())
		u.s.store.log("warn", "更新沒有完成", err.Error()+"。目前版本繼續執行", "")
	}
	return err
}

func (u *Updater) replace(m *Manifest, show bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	next, old := exe+".update", exe+".old"
	u.set("downloading", "")
	if err := u.download(m, next); err != nil {
		return err
	}
	probe := filepath.Join(u.s.store.dir, "update-test.exe")
	defer os.Remove(probe)
	os.Remove(probe)
	if err := copyVerified(next, probe, m.SHA256); err != nil {
		return errors.New("無法測試新版本，可能被防毒軟體擋下")
	}
	c := hidden(probe, "-verify", m.Version)
	if c.Start() != nil {
		return errors.New("新版本無法執行，可能被防毒軟體擋下")
	}
	t := time.AfterFunc(20*time.Second, func() { c.Process.Kill() })
	c.Wait()
	t.Stop()
	if c.ProcessState == nil || c.ProcessState.ExitCode() != 42 {
		os.Remove(next)
		return errors.New("新版本沒有通過啟動測試")
	}
	if err := u.quiet(); err != nil {
		return err
	}
	u.set("installing", "")
	os.Remove(old)
	if os.Rename(exe, old) != nil {
		return errors.New("無法替換程式檔案")
	}
	if os.Rename(next, exe) != nil {
		os.Rename(old, exe)
		return errors.New("無法替換程式檔案")
	}
	args := []string{"-updated"}
	if !show {
		args = append(args, "-bg")
	}
	if !fileMatches(exe, m) || exec.Command(exe, args...).Start() != nil {
		os.Remove(exe)
		os.Rename(old, exe)
		return errors.New("新版本無法啟動，已改回目前版本")
	}
	u.s.store.log("info", "正在更新到 "+m.Version, "程式會自動重新啟動", "")
	go u.s.quit()
	return nil
}

func (u *Updater) run() {
	time.Sleep(45 * time.Second)
	for {
		wait := 6 * time.Hour
		u.s.store.mu.Lock()
		on := !u.s.store.NoUpdate
		u.s.store.mu.Unlock()
		if on {
			if u.check() != nil {
				wait = time.Hour
			} else {
				u.mu.Lock()
				ready := u.next != nil
				u.mu.Unlock()
				if ready && u.install(false) != nil {
					wait = 30 * time.Minute
				}
			}
		}
		time.Sleep(wait)
	}
}

func (u *Updater) status() map[string]any {
	u.mu.Lock()
	defer u.mu.Unlock()
	return map[string]any{"version": version, "latest": u.latest, "checked": u.checked, "state": u.state, "fault": u.fault, "ready": u.next != nil}
}

func afterUpdate(s *Store) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	s.log("info", "已更新到 "+version, "", "")
	go func() {
		for i := 0; i < 20; i++ {
			if err := os.Remove(exe + ".old"); err == nil || os.IsNotExist(err) {
				return
			}
			time.Sleep(time.Second)
		}
	}()
}
