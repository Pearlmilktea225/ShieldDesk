package main

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

//go:embed ui/index.html
var ui embed.FS

func main() {
	bg := flag.Bool("bg", false, "")
	drill := flag.String("drill", "", "")
	probe := flag.String("probe", "", "")
	scan := flag.String("scan", "", "")
	verify := flag.String("verify", "", "")
	updated := flag.Bool("updated", false, "")
	flag.Parse()
	if *verify != "" {
		if *verify == version {
			os.Exit(42)
		}
		os.Exit(1)
	}
	if *probe != "" {
		if filepath.Base(*probe) == "probe" {
			probeChild(*probe)
		}
		return
	}
	if *drill != "" {
		drillChild(*drill)
		return
	}
	dir := filepath.Join(os.Getenv("LOCALAPPDATA"), "ShieldDesk")
	os.MkdirAll(dir, 0o700)
	session := filepath.Join(dir, "session")
	first := onlyInstance()
	for i := 0; *updated && !first && i < 60; i++ {
		time.Sleep(500 * time.Millisecond)
		first = onlyInstance()
	}
	if !first {
		if b, err := os.ReadFile(session); err == nil && !*bg {
			if *scan != "" {
				askScan(string(b), *scan)
			}
			openWindow(string(b))
		}
		return
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	pass := newID() + newID()
	host := l.Addr().String()
	link := "http://" + host + "/?k=" + pass
	os.WriteFile(session, []byte(link), 0o600)
	store := openStore(dir)
	guard := newGuard(store, openVault(dir), userFolders())
	guard.start()
	var once sync.Once
	s := &server{store: store, guard: guard, pass: pass, host: host}
	s.class = &Class{s: s}
	quit := func() {
		once.Do(func() {
			s.class.leave()
			guard.mu.Lock()
			list := append([]Frozen{}, guard.frozen...)
			guard.mu.Unlock()
			for _, f := range list {
				guard.decide(f.ID, "resume")
			}
			guard.unplant()
			guard.vault.flush()
			store.flush()
			os.Remove(session)
			closeTray()
			os.Exit(0)
		})
	}
	s.quit = quit
	s.update = &Updater{s: s}
	if *updated {
		afterUpdate(store)
	}
	go s.update.run()
	go guard.watchHarden(s)
	if autostart() {
		setAutostart(true)
	}
	if *scan != "" {
		go guard.scanPath(*scan)
	}
	go http.Serve(l, s)
	if !*bg {
		openWindow(link)
	}
	runTray(func() { openWindow(link) }, quit)
	select {}
}

func askScan(link, path string) {
	u, err := url.Parse(link)
	if err != nil {
		return
	}
	b, _ := json.Marshal(map[string]string{"act": "scanpath", "id": path})
	r, err := http.NewRequest("POST", "http://"+u.Host+"/api/do", bytes.NewReader(b))
	if err != nil {
		return
	}
	r.Header.Set("X-Shield", "1")
	r.AddCookie(&http.Cookie{Name: "k", Value: u.Query().Get("k")})
	c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{}}
	if res, err := c.Do(r); err == nil {
		res.Body.Close()
	}
}

type server struct {
	store      *Store
	guard      *Guard
	pass, host string
	quit       func()
	hmu        sync.Mutex
	harden     map[string]any
	class      *Class
	update     *Updater
}

const version = "1.7.0"

func (s *server) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	same := func(a string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(s.pass)) == 1 }
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("X-Frame-Options", "DENY")
	rw.Header().Set("Referrer-Policy", "no-referrer")
	rw.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:")
	if r.Host != s.host {
		http.Error(rw, "", 403)
		return
	}
	if r.URL.Path == "/" && same(r.URL.Query().Get("k")) {
		http.SetCookie(rw, &http.Cookie{Name: "k", Value: s.pass, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		b, _ := ui.ReadFile("ui/index.html")
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.Write(b)
		return
	}
	if c, err := r.Cookie("k"); err != nil || !same(c.Value) || r.Header.Get("X-Shield") != "1" {
		http.Error(rw, "", 403)
		return
	}
	reply := func(v any) {
		rw.Header().Set("Content-Type", "application/json")
		json.NewEncoder(rw).Encode(v)
	}
	switch r.URL.Path {
	case "/api/state":
		reply(s.state())
	case "/api/harden":
		s.hmu.Lock()
		defer s.hmu.Unlock()
		if s.harden == nil || r.URL.Query().Get("fresh") == "1" {
			if now := readHarden(); len(now) > 0 || s.harden == nil {
				s.setHarden(now)
			}
		}
		reply(s.harden)
	case "/api/extensions":
		reply(extensions())
	case "/api/startup":
		reply(s.guard.startList())
	case "/api/tamper":
		reply(s.guard.tampers())
	case "/api/letter":
		b, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, 12<<20))
		if r.Method != "POST" || err != nil {
			http.Error(rw, "", 400)
			return
		}
		l := judgeLetter(b)
		l.lookup()
		reply(l)
	case "/api/conns":
		reply(s.guard.connections())
	case "/api/check":
		reply(s.guard.selfCheck())
	case "/api/damaged":
		reply(s.guard.vault.damaged(""))
	case "/api/leak":
		text, err := leakRange(r.URL.Query().Get("p"))
		reply(map[string]any{"ok": err == nil, "text": text})
	case "/api/lookup":
		reply(map[string]string{"result": lookupHost(r.URL.Query().Get("host"))})
	case "/api/drives":
		reply(exportDrives())
	case "/api/find":
		reply(s.class.find())
	case "/api/class":
		var q classCall
		if r.Method != "POST" || json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&q) != nil {
			http.Error(rw, "", 400)
			return
		}
		m := ""
		if err := s.class.call(q); err != nil {
			m = err.Error()
		}
		reply(map[string]string{"error": m})
	case "/api/do":
		if r.Method != "POST" {
			http.Error(rw, "", 405)
			return
		}
		var q struct {
			Act, ID string
			On      bool
		}
		if json.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&q) != nil {
			http.Error(rw, "", 400)
			return
		}
		m := ""
		if err := s.do(q.Act, q.ID, q.On); err != nil {
			m = err.Error()
		}
		reply(map[string]string{"error": m})
	default:
		http.NotFound(rw, r)
	}
}

func (s *server) do(act, id string, on bool) error {
	g := s.guard
	switch act {
	case "guard":
		g.mu.Lock()
		g.on = on
		g.mu.Unlock()
		if on {
			s.store.log("info", "已開啟即時防護", "", "")
		} else {
			s.store.log("warn", "已暫停即時防護", "檔案和勒索監控都停止了", "")
		}
	case "clipboard":
		s.store.mu.Lock()
		s.store.Clipboard, s.store.dirty = on, true
		s.store.mu.Unlock()
	case "backup":
		g.vault.mu.Lock()
		g.vault.On, g.vault.dirty = on, true
		g.vault.mu.Unlock()
		if on {
			go g.backupAll()
		}
	case "forget":
		g.vault.forget("")
	case "recover":
		if id == "" {
			g.recoverAll()
			return nil
		}
		return g.vault.restore(id)
	case "update":
		return s.update.install(true)
	case "updatecheck":
		return s.update.check()
	case "autoupdate":
		s.store.mu.Lock()
		s.store.NoUpdate, s.store.dirty = !on, true
		s.store.mu.Unlock()
	case "export":
		return g.export(id)
	case "isolate":
		return g.isolate(on)
	case "firewall":
		return g.firewall(id, on)
	case "autostart":
		if !setAutostart(on) || autostart() != on {
			return errors.New("無法更改開機設定，可能被防毒軟體或管理員原則擋下")
		}
	case "scan":
		go g.scanAll()
	case "drill":
		go g.runDrill()
	case "test":
		return g.dropTest()
	case "restore":
		return s.store.release(id, true)
	case "delete":
		return s.store.release(id, false)
	case "resume", "kill":
		return g.decide(id, act)
	case "clear":
		s.store.mu.Lock()
		s.store.Events, s.store.dirty = nil, true
		s.store.mu.Unlock()
	case "fix":
		err := applyFix(id, on)
		if err == nil && !on {
			s.hmu.Lock()
			if s.harden != nil {
				s.harden[id] = false
			}
			s.hmu.Unlock()
		}
		return err
	case "startup":
		return g.startSwitch(id, on)
	case "untamper":
		return g.undoTamper(id)
	case "report":
		return s.report()
	case "menu":
		return setMenu(on)
	case "cloud":
		s.store.mu.Lock()
		s.store.NoCloud, s.store.dirty = !on, true
		s.store.mu.Unlock()
	case "scanpath":
		go g.scanPath(id)
	case "reveal":
		s.store.mu.Lock()
		p := ""
		for _, e := range s.store.Events {
			if e.ID == id {
				p = e.Path
			}
		}
		s.store.mu.Unlock()
		if p != "" {
			return exec.Command("explorer", filepath.Dir(p)).Start()
		}
	case "quit":
		time.AfterFunc(300*time.Millisecond, s.quit)
	}
	return nil
}

func (s *server) state() map[string]any {
	auto, menu := autostart(), menuOn()
	class, update := s.class.state(), s.update.status()
	g := s.guard
	g.mu.Lock()
	m := map[string]any{"on": g.on, "dirs": g.dirs, "broken": g.broken, "canaries": len(g.canary), "frozen": append([]Frozen{}, g.frozen...), "drill": g.drill, "busy": g.busy, "out": g.out, "began": g.began.UnixMilli(), "autostart": auto}
	g.mu.Unlock()
	g.vault.mu.Lock()
	m["vault"] = map[string]any{"on": g.vault.On, "files": len(g.vault.Files), "bytes": g.vault.bytes, "full": g.vault.full}
	g.vault.mu.Unlock()
	s.store.mu.Lock()
	m["clipboard"] = s.store.Clipboard
	m["cloud"], m["menu"] = !s.store.NoCloud, menu
	m["autoupdate"], m["update"] = !s.store.NoUpdate, update
	m["class"], m["devset"] = class, s.store.DevHash != ""
	m["isolated"], m["walled"] = s.store.Isolated, len(s.store.Firewall)
	m["events"] = append([]Event{}, s.store.Events...)
	m["held"] = append([]Held{}, s.store.Held...)
	m["scanned"], m["blocked"], m["startup"] = s.store.Scanned, s.store.Blocked, len(s.store.Startup)
	s.store.mu.Unlock()
	return m
}
