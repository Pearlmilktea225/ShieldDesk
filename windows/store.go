package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Event struct {
	ID     string `json:"id"`
	Time   int64  `json:"time"`
	Level  string `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Path   string `json:"path"`
}

type Held struct {
	ID      string   `json:"id"`
	Time    int64    `json:"time"`
	Path    string   `json:"path"`
	Reasons []string `json:"reasons"`
	Hash    string   `json:"hash"`
	Size    int64    `json:"size"`
}

type Store struct {
	mu         sync.Mutex
	dir        string
	Events     []Event           `json:"events"`
	Held       []Held            `json:"held"`
	Allowed    map[string]bool   `json:"allowed"`
	Startup    map[string]string `json:"startup"`
	Firewall   map[string]string `json:"firewall"`
	NoCloud    bool              `json:"nocloud"`
	Extensions map[string]bool   `json:"extensions"`
	Tampers    map[string]bool   `json:"tampers"`
	Roots      map[string]bool   `json:"roots"`
	Paused     map[string]Paused `json:"paused"`
	NoUpdate   bool              `json:"noupdate"`
	DevSalt    string            `json:"devsalt"`
	DevHash    string            `json:"devhash"`
	Clipboard  bool              `json:"clipboard"`
	Tasks      map[string]bool   `json:"tasks"`
	Isolated   bool              `json:"isolated"`
	Scanned    int               `json:"scanned"`
	Blocked    int               `json:"blocked"`
	Baseline   bool              `json:"baseline"`
	dirty      bool
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func openStore(dir string) *Store {
	os.MkdirAll(filepath.Join(dir, "quarantine"), 0o700)
	s := &Store{dir: dir}
	if b, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		json.Unmarshal(b, s)
	}
	if s.Allowed == nil {
		s.Allowed = map[string]bool{}
	}
	if s.Firewall == nil {
		s.Firewall = map[string]string{}
	}
	if s.Paused == nil {
		s.Paused = map[string]Paused{}
	}
	if s.Startup == nil {
		s.Startup = map[string]string{}
	}
	go func() {
		for range time.Tick(3 * time.Second) {
			s.flush()
		}
	}()
	return s
}

func (s *Store) flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return
	}
	b, _ := json.Marshal(s)
	p := filepath.Join(s.dir, "state.json")
	if os.WriteFile(p+".new", b, 0o600) == nil && os.Rename(p+".new", p) == nil {
		s.dirty = false
	}
}

func (s *Store) log(level, title, detail, path string) {
	s.mu.Lock()
	s.Events = append([]Event{{newID(), time.Now().UnixMilli(), level, title, detail, path}}, s.Events...)
	if len(s.Events) > 500 {
		s.Events = s.Events[:500]
	}
	s.dirty = true
	s.mu.Unlock()
	if level == "high" {
		notify(title, detail)
	}
}

func (s *Store) blob(id string) string {
	return filepath.Join(s.dir, "quarantine", id+".bin")
}

func transform(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	buf := make([]byte, 1<<16)
	for {
		n, e := in.Read(buf)
		for i := range buf[:n] {
			buf[i] ^= 0xA5
		}
		if _, w := out.Write(buf[:n]); w != nil {
			err = w
			break
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			err = e
			break
		}
	}
	if err == nil {
		err = out.Sync()
	}
	if c := out.Close(); err == nil {
		err = c
	}
	if err != nil {
		os.Remove(dst)
	}
	return err
}

func (s *Store) quarantine(path string, v Verdict) error {
	id := newID()
	if err := transform(path, s.blob(id)); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		os.Remove(s.blob(id))
		return err
	}
	s.mu.Lock()
	s.Held = append([]Held{{id, time.Now().UnixMilli(), path, v.Reasons, v.Hash, v.Size}}, s.Held...)
	s.Blocked++
	s.dirty = true
	s.mu.Unlock()
	s.flush()
	return nil
}

func (s *Store) release(id string, restore bool) error {
	s.mu.Lock()
	at := -1
	for i, h := range s.Held {
		if h.ID == id {
			at = i
		}
	}
	if at < 0 {
		s.mu.Unlock()
		return errors.New("找不到這個項目")
	}
	h := s.Held[at]
	if restore {
		s.Allowed[h.Hash] = true
	}
	s.mu.Unlock()
	if restore {
		if _, err := os.Stat(h.Path); err == nil {
			return errors.New("原本的位置已經有同名檔案")
		}
		if err := transform(s.blob(id), h.Path); err != nil {
			return errors.New("無法還原到原本的位置")
		}
	}
	os.Remove(s.blob(id))
	s.mu.Lock()
	for i, x := range s.Held {
		if x.ID == id {
			s.Held = append(s.Held[:i:i], s.Held[i+1:]...)
			break
		}
	}
	s.dirty = true
	s.mu.Unlock()
	if restore {
		s.log("info", "已還原檔案", "之後不再攔截相同內容的檔案", h.Path)
	} else {
		s.log("info", "已永久刪除檔案", "", h.Path)
	}
	return nil
}
