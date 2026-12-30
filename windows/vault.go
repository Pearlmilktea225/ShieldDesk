package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"
)

const (
	vaultMax  = 2 << 30
	vaultFile = 50 << 20
	vaultKeep = 3
	diskFloor = 5 << 30
)

var backupExt = set("doc docx xls xlsx ppt pptx pdf odt ods odp txt md csv jpg jpeg png heic webp gif psd ai hwp epub")

type Version struct {
	Hash string `json:"h"`
	Time int64  `json:"t"`
	Mod  int64  `json:"m"`
	Size int64  `json:"s"`
}

type Vault struct {
	mu    sync.Mutex
	dir   string
	On    bool                 `json:"on"`
	Files map[string][]Version `json:"files"`
	Names map[string]string    `json:"names"`
	bytes int64
	refs  map[string]int
	dirty bool
	full  bool
}

type Damaged struct {
	Path  string `json:"path"`
	State string `json:"state"`
	Time  int64  `json:"time"`
	Size  int64  `json:"size"`
}

func openVault(dir string) *Vault {
	v := &Vault{dir: filepath.Join(dir, "vault"), On: true}
	os.MkdirAll(v.dir, 0o700)
	if b, err := os.ReadFile(filepath.Join(v.dir, "index.json")); err == nil {
		json.Unmarshal(b, v)
	}
	if v.Files == nil {
		v.Files, v.Names = map[string][]Version{}, map[string]string{}
	}
	v.refs = map[string]int{}
	for _, l := range v.Files {
		for _, x := range l {
			if v.refs[x.Hash]++; v.refs[x.Hash] == 1 {
				v.bytes += x.Size
			}
		}
	}
	go func() {
		for range time.Tick(5 * time.Second) {
			v.flush()
		}
	}()
	return v
}

func (v *Vault) flush() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.dirty {
		return
	}
	b, _ := json.Marshal(v)
	p := filepath.Join(v.dir, "index.json")
	if os.WriteFile(p+".new", b, 0o600) == nil && os.Rename(p+".new", p) == nil {
		v.dirty = false
	}
}

func (v *Vault) blob(h string) string { return filepath.Join(v.dir, h[:2], h) }

func (v *Vault) unref(x Version) {
	if v.refs[x.Hash]--; v.refs[x.Hash] <= 0 {
		delete(v.refs, x.Hash)
		v.bytes -= x.Size
		os.Remove(v.blob(x.Hash))
	}
}

func freeSpace(p string) uint64 {
	var n uint64
	kernel32.NewProc("GetDiskFreeSpaceExW").Call(uintptr(unsafe.Pointer(w(p))), uintptr(unsafe.Pointer(&n)), 0, 0)
	return n
}

func textBroken(path string) bool {
	if e := ext(path); e != "txt" && e != "md" && e != "csv" {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 1024)
	n, _ := io.ReadFull(f, b)
	b = b[:n]
	if n < 64 || utf8.Valid(b[:n-min(n, 4)]) || b[0] == 0xff || b[0] == 0xfe {
		return false
	}
	ctrl := 0
	for _, c := range b {
		if c < 9 || c > 13 && c < 32 {
			ctrl++
		}
	}
	return ctrl > n/20
}

func headerFits(path string) bool {
	want, known := magics[ext(path)]
	if !known {
		return true
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 16)
	n, _ := io.ReadFull(f, head)
	for _, m := range want {
		if strings.HasPrefix(string(head[:n]), m) {
			return true
		}
	}
	e := ext(path)
	if e != "jpg" && e != "jpeg" && e != "png" {
		return false
	}
	for _, m := range []string{"\x89PNG", "\xff\xd8\xff", "RIFF", "GIF8"} {
		if strings.HasPrefix(string(head[:n]), m) {
			return true
		}
	}
	return false
}

func broken(path string) bool { return looksEncrypted(path) || textBroken(path) }

func (v *Vault) save(path string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	st, err := os.Stat(path)
	if err != nil || !v.On || !backupExt[ext(path)] || st.Size() == 0 || st.Size() > vaultFile {
		return false
	}
	k, mod := key(path), st.ModTime().UnixMilli()
	list := v.Files[k]
	if len(list) > 0 && list[0].Mod == mod && list[0].Size == st.Size() {
		return false
	}
	if broken(path) || !headerFits(path) {
		return false
	}
	if v.bytes+st.Size() > vaultMax || freeSpace(v.dir) < diskFloor {
		v.full = true
		return false
	}
	v.full = false
	in, err := os.Open(path)
	if err != nil {
		return false
	}
	defer in.Close()
	tmp := filepath.Join(v.dir, "copy.new")
	out, err := os.Create(tmp)
	if err != nil {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	if c := out.Close(); err != nil || c != nil {
		os.Remove(tmp)
		return false
	}
	x := Version{hex.EncodeToString(h.Sum(nil)), time.Now().UnixMilli(), mod, n}
	if len(list) > 0 && list[0].Hash == x.Hash {
		list[0].Mod = mod
		v.dirty = true
		os.Remove(tmp)
		return false
	}
	if v.refs[x.Hash] == 0 {
		os.MkdirAll(filepath.Dir(v.blob(x.Hash)), 0o700)
		if os.Rename(tmp, v.blob(x.Hash)) != nil {
			os.Remove(tmp)
			return false
		}
		v.bytes += n
	} else {
		os.Remove(tmp)
	}
	v.refs[x.Hash]++
	list = append([]Version{x}, list...)
	for len(list) > vaultKeep {
		v.unref(list[len(list)-1])
		list = list[:len(list)-1]
	}
	v.Files[k], v.Names[k] = list, path
	v.dirty = true
	return true
}

func (v *Vault) damaged(under string) []Damaged {
	v.mu.Lock()
	type item struct {
		p string
		x Version
	}
	var all []item
	for k, l := range v.Files {
		if under == "" || within(k, under) {
			all = append(all, item{v.Names[k], l[0]})
		}
	}
	v.mu.Unlock()
	out := []Damaged{}
	listing := map[string][]string{}
	for _, i := range all {
		st, err := os.Stat(i.p)
		if err == nil {
			if st.ModTime().UnixMilli() == i.x.Mod && st.Size() == i.x.Size {
				continue
			}
			if broken(i.p) {
				out = append(out, Damaged{i.p, "damaged", i.x.Time, i.x.Size})
			}
			continue
		}
		if !os.IsNotExist(err) {
			continue
		}
		d := filepath.Dir(i.p)
		if _, ok := listing[d]; !ok {
			es, _ := os.ReadDir(d)
			listing[d] = []string{}
			for _, e := range es {
				listing[d] = append(listing[d], e.Name())
			}
		}
		state := "missing"
		for _, n := range listing[d] {
			if strings.HasPrefix(strings.ToLower(n), strings.ToLower(filepath.Base(i.p))+".") && broken(filepath.Join(d, n)) {
				state = "damaged"
			}
		}
		out = append(out, Damaged{i.p, state, i.x.Time, i.x.Size})
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].State != out[b].State {
			return out[a].State == "damaged"
		}
		return out[a].Path < out[b].Path
	})
	return out
}

func (v *Vault) restore(path string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	l := v.Files[key(path)]
	if len(l) == 0 {
		return errors.New("沒有這個檔案的備份")
	}
	path = v.Names[key(path)]
	os.MkdirAll(filepath.Dir(path), 0o755)
	tmp := path + ".restore"
	in, err := os.Open(v.blob(l[0].Hash))
	if err != nil {
		return errors.New("備份檔遺失")
	}
	defer in.Close()
	out, err := os.Create(tmp)
	if err != nil {
		return errors.New("無法寫入原本的資料夾")
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if c := out.Close(); err != nil || c != nil || hex.EncodeToString(h.Sum(nil)) != l[0].Hash {
		os.Remove(tmp)
		return errors.New("備份內容不完整，沒有還原")
	}
	if _, err := os.Stat(path); err == nil {
		if os.Rename(path, path+".damaged") != nil {
			os.Remove(tmp)
			return errors.New("原本的檔案正在使用中，關閉後再試")
		}
	}
	if os.Rename(tmp, path) != nil {
		return errors.New("無法還原到原本的位置")
	}
	t := time.UnixMilli(l[0].Mod)
	os.Chtimes(path, t, t)
	return nil
}

func (v *Vault) forget(under string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, l := range v.Files {
		if under == "" || within(k, under) {
			for _, x := range l {
				v.unref(x)
			}
			delete(v.Files, k)
			delete(v.Names, k)
		}
	}
	v.full = false
	v.dirty = true
}

func (g *Guard) backupOK() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.frozen) == 0 && time.Since(g.attacked) > time.Minute
}

func (g *Guard) backupAll() {
	n := 0
	for _, d := range g.dirs {
		filepath.WalkDir(d, func(p string, e os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if e.IsDir() {
				if skip(p+`\`) || strings.HasPrefix(e.Name(), drillName) {
					return filepath.SkipDir
				}
				return nil
			}
			if !backupExt[ext(p)] || !e.Type().IsRegular() || g.isBait(p) || !g.backupOK() {
				return nil
			}
			if g.vault.save(p) {
				n++
				time.Sleep(25 * time.Millisecond)
			}
			return nil
		})
	}
	if n > 0 {
		g.store.log("info", "檔案備份完成", fmt.Sprintf("新增 %d 個檔案的備份", n), "")
	}
}

func (g *Guard) isBait(p string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.canary[key(p)]
	return ok
}

func (g *Guard) recoverAll() {
	ok, bad := 0, 0
	for _, d := range g.vault.damaged("") {
		if d.State != "damaged" {
			continue
		}
		if g.vault.restore(d.Path) == nil {
			ok++
		} else {
			bad++
		}
	}
	g.store.log("info", "檔案救回完成", fmt.Sprintf("救回 %d 個，%d 個失敗。損毀的版本保留為 .damaged", ok, bad), "")
}
