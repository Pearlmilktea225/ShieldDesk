package main

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Frozen struct {
	ID      string `json:"id"`
	PID     uint32 `json:"pid"`
	Name    string `json:"name"`
	Path    string `json:"path"`
	Why     string `json:"why"`
	Time    int64  `json:"time"`
	started time.Time
}

type Drill struct {
	Running bool   `json:"running"`
	Total   int    `json:"total"`
	Lost    int    `json:"lost"`
	Caught  bool   `json:"caught"`
	Took    int64  `json:"took"`
	Error   string `json:"error"`
	Saved   int    `json:"saved"`
	Done    bool   `json:"done"`
	dir     string
	began   time.Time
	child   *exec.Cmd
	hit     chan struct{}
}

type Guard struct {
	mu       sync.Mutex
	store    *Store
	dirs     []string
	broken   []string
	on       bool
	closing  bool
	canary   map[string][32]byte
	pending  map[string]time.Time
	hits     map[string]time.Time
	sample   map[uint32]proc
	tripped  time.Time
	attacked time.Time
	frozen   []Frozen
	drill    Drill
	fast     map[string]time.Time
	folders  map[string]bool
	busy     bool
	vault    *Vault
	trace    []map[uint32]proc
	history  []shot
	sampled  time.Time
	base     map[uint32]float64
	cleared  map[uint32]time.Time
	caught   string
	caughtAt time.Time
	still    int
	traced   time.Time
	conns    []Conn
	out      Export
	began    time.Time
}

func newGuard(s *Store, v *Vault, dirs []string) *Guard {
	g := &Guard{store: s, vault: v, dirs: dirs, on: true, canary: map[string][32]byte{}, pending: map[string]time.Time{}, hits: map[string]time.Time{}, folders: map[string]bool{}, fast: map[string]time.Time{}, cleared: map[uint32]time.Time{}, began: time.Now()}
	return g
}

func (g *Guard) start() {
	ch := make(chan change, 4096)
	for _, d := range g.dirs {
		d := d
		lost := func() {
			g.mu.Lock()
			g.broken = append(g.broken, d)
			g.mu.Unlock()
			g.store.log("high", "資料夾監控中斷", "請結束後重新啟動資安防護台", d)
		}
		if watchDir(d, ch, lost) != nil {
			lost()
		}
	}
	if watchDir(g.vault.dir, ch, func() {}) == nil {
		g.plantAt(g.vaultBait())
	}
	g.plant()
	g.sample, g.sampled = processes(), time.Now()
	go func() {
		for c := range ch {
			g.handle(c)
		}
	}()
	go func() {
		for range time.Tick(500 * time.Millisecond) {
			g.scanPending()
		}
	}()
	go func() {
		for range time.Tick(4 * time.Second) {
			p := processes()
			g.mu.Lock()
			g.sample, g.sampled = p, time.Now()
			if g.history = append(g.history, shot{g.sampled, p}); len(g.history) > 6 {
				g.history = g.history[1:]
			}
			g.mu.Unlock()
		}
	}()
	go func() {
		for range time.Tick(60 * time.Millisecond) {
			g.scanFast()
		}
	}()
	go g.watchProcesses()
	go g.watchDrives()
	go g.watchClipboard()
	go g.watchTamper()
	go func() {
		for {
			g.checkTasks()
			g.checkExtensions()
			time.Sleep(5 * time.Minute)
		}
	}()
	go func() {
		time.Sleep(10 * time.Second)
		g.backupAll()
		for range time.Tick(time.Hour) {
			g.backupAll()
		}
	}()
	go func() {
		g.checkStartup()
		for range time.Tick(20 * time.Second) {
			g.checkStartup()
		}
	}()
}

func key(p string) string { return strings.ToLower(filepath.Clean(p)) }

func (g *Guard) plantAt(path string) {
	body := make([]byte, 6144)
	rand.Read(body)
	copy(body, "PK\x03\x04")
	sum := sha256.Sum256(body)
	g.mu.Lock()
	g.canary[key(path)] = sum
	g.mu.Unlock()
	os.Remove(path)
	if os.WriteFile(path, body, 0o644) != nil {
		g.mu.Lock()
		delete(g.canary, key(path))
		g.mu.Unlock()
		return
	}
	hide(path)
}

func (g *Guard) plant() {
	for _, d := range g.dirs {
		for _, n := range []string{"!0_帳務備份.docx", "zz_帳務備份.xlsx"} {
			g.plantAt(filepath.Join(d, n))
		}
	}
}

func (g *Guard) vaultBait() string { return filepath.Join(g.vault.dir, "!0_index.docx") }

func (g *Guard) unplant() {
	g.mu.Lock()
	g.closing = true
	list := g.canary
	g.canary = map[string][32]byte{}
	g.mu.Unlock()
	for p := range list {
		os.Remove(p)
	}
}

func skip(p string) bool {
	l := strings.ToLower(p)
	return strings.Contains(l, `\node_modules\`) || strings.Contains(l, `\.git\`) || strings.Contains(l, `\__pycache__\`)
}

func (g *Guard) handle(c change) {
	g.mu.Lock()
	want, bait := g.canary[key(c.path)]
	on := g.on && !g.closing
	g.mu.Unlock()
	if !on || skip(c.path) {
		return
	}
	if bait {
		go func() {
			time.Sleep(40 * time.Millisecond)
			gone := false
			for i := 0; i < 5; i++ {
				b, err := os.ReadFile(c.path)
				if err == nil && sha256.Sum256(b) == want {
					return
				}
				gone = os.IsNotExist(err)
				if err == nil && len(b) > 0 || gone {
					break
				}
				time.Sleep(60 * time.Millisecond)
			}
			g.mu.Lock()
			now, still := g.canary[key(c.path)]
			ok := still && now == want && !g.closing
			g.mu.Unlock()
			if ok {
				if gone {
					g.trip(c.path, "誘餌檔案被刪除或改名", 200)
				} else {
					g.mark()
					g.mu.Lock()
					age := time.Since(g.caughtAt)
					again := g.caught != "" && age > 400*time.Millisecond && age < 8*time.Second
					g.mu.Unlock()
					if again {
						g.correct(c.path)
					} else {
						g.trip(c.path, "誘餌檔案被改寫", 5)
					}
				}
			}
		}()
		return
	}
	if within(c.path, g.vault.dir) || c.action == 2 || c.action == 4 {
		return
	}
	g.mu.Lock()
	g.pending[c.path] = time.Now()
	if len(g.fast) < 5000 && mayEncrypt(c.path) {
		g.fast[c.path] = time.Now()
	}
	if c.action == 1 || c.action == 5 {
		if len(g.folders) > 5000 {
			g.folders = map[string]bool{}
		}
		g.folders[key(c.path)] = true
	}
	g.mu.Unlock()
}

func (g *Guard) scanPending() {
	var ready []string
	g.mu.Lock()
	for p, t := range g.pending {
		if time.Since(t) > 700*time.Millisecond {
			ready = append(ready, p)
			delete(g.pending, p)
		}
	}
	g.mu.Unlock()
	for _, p := range ready {
		st, err := os.Stat(p)
		if err == nil && st.IsDir() {
			g.queueFolder(p)
			continue
		}
		if err != nil || !st.Mode().IsRegular() || partialExt[ext(p)] {
			continue
		}
		if g.inspect(p, st.Size()) != "high" && !g.isBait(p) && g.backupOK() {
			g.vault.save(p)
		}
	}
}

func (g *Guard) scanFast() {
	var ready []string
	g.mu.Lock()
	for p, t := range g.fast {
		if time.Since(t) > 120*time.Millisecond {
			ready = append(ready, p)
			delete(g.fast, p)
		}
	}
	g.mu.Unlock()
	for _, p := range ready {
		if !looksEncrypted(p) {
			continue
		}
		g.mark()
		if g.stillGoing() {
			g.correct(p)
			return
		}
		g.mu.Lock()
		for k, t := range g.hits {
			if time.Since(t) > 20*time.Second {
				delete(g.hits, k)
			}
		}
		g.hits[key(p)] = time.Now()
		burst := len(g.hits) >= 5
		if burst {
			g.hits = map[string]time.Time{}
		}
		g.mu.Unlock()
		if burst {
			g.trip(p, "短時間內有多個檔案內容變成無法辨識", 5)
			return
		}
	}
}

func (g *Guard) queueFolder(dir string) {
	g.mu.Lock()
	fresh := g.folders[key(dir)]
	delete(g.folders, key(dir))
	g.mu.Unlock()
	if !fresh || skip(dir+`\`) {
		return
	}
	n := 0
	filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil
		}
		if n++; n > 5000 {
			return filepath.SkipAll
		}
		g.mu.Lock()
		if g.pending[p].IsZero() {
			g.pending[p] = time.Now()
		}
		g.mu.Unlock()
		return nil
	})
}

func interesting(p string) bool {
	e := ext(p)
	if scriptExt[e] {
		return true
	}
	return runExt[e] || baitExt[e] || e == "docm" || e == "xlsm" || e == "pptm" || e == "zip" || strings.ContainsRune(filepath.Base(p), '\u202e')
}

func (g *Guard) inspect(p string, size int64) string { return g.examine(p, size, false) }

func (g *Guard) examine(p string, size int64, asked bool) string {
	if !asked && !interesting(p) || size > 1<<30 || size == 0 {
		return "ok"
	}
	g.mu.Lock()
	_, bait := g.canary[key(p)]
	g.mu.Unlock()
	if bait {
		return "ok"
	}
	v, err := scanFile(p)
	if err != nil {
		g.mu.Lock()
		if _, e := os.Stat(p); e == nil && g.pending[p].IsZero() && time.Since(g.began) > 0 {
			if n := g.retry(p); n < 20 {
				g.pending[p] = time.Now().Add(time.Second)
			}
		}
		g.mu.Unlock()
		return "ok"
	}
	g.store.mu.Lock()
	g.store.Scanned++
	g.store.dirty = true
	allowed := g.store.Allowed[v.Hash]
	g.store.mu.Unlock()
	if allowed {
		return "ok"
	}
	web := fromInternet(p)
	if v.Level != "high" && (runExt[ext(p)] || v.Level == "warn" || asked) && (web || asked) {
		g.cloudCheck(p, &v)
	}
	if v.Level != "high" && (runExt[ext(p)] || v.Level == "warn" || asked) && (web || asked) && defenderScan(p) {
		v.Level = "high"
		v.Reasons = append(v.Reasons, "Microsoft Defender 判定為惡意檔案")
	}
	why := strings.Join(v.Reasons, "；")
	switch v.Level {
	case "high":
		if err := g.store.quarantine(p, v); err != nil {
			g.store.log("high", "發現危險檔案但無法隔離", why+"。請不要打開它", p)
		} else {
			g.store.log("high", "已隔離危險檔案", why, p)
		}
	case "warn":
		g.store.log("warn", "這個檔案需要留意", why, p)
	}
	return v.Level
}

var retries = map[string]int{}

func (g *Guard) retry(p string) int {
	if len(retries) > 2000 {
		retries = map[string]int{}
	}
	retries[p]++
	return retries[p]
}

var hosts = set("powershell.exe pwsh.exe cmd.exe wscript.exe cscript.exe mshta.exe rundll32.exe regsvr32.exe python.exe pythonw.exe node.exe java.exe javaw.exe")
var never = set("explorer.exe dwm.exe csrss.exe winlogon.exe lsass.exe services.exe svchost.exe wininit.exe smss.exe fontdrvhost.exe sihost.exe taskhostw.exe ctfmon.exe searchhost.exe startmenuexperiencehost.exe onedrive.exe msmpeng.exe wineserver.exe winedevice.exe plugplay.exe rpcss.exe conhost.exe")

func suspectable(p proc) bool {
	n := strings.ToLower(p.Name)
	if p.PID == uint32(os.Getpid()) || p.PID < 8 || p.Path == "" || never[n] {
		return false
	}
	if hosts[n] {
		return true
	}
	for _, v := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if d := os.Getenv(v); d != "" && within(p.Path, d) {
			return false
		}
	}
	return true
}

func trusted(p proc) bool {
	return !hosts[strings.ToLower(p.Name)] && !ownExe(p.Path) && signature(p.Path) == "valid"
}

func (g *Guard) mark() {
	now := processes()
	g.mu.Lock()
	if time.Since(g.traced) > 20*time.Second {
		g.trace = nil
	}
	if len(g.trace) == 0 {
		g.base = rates(g.history)
	}
	g.traced = time.Now()
	if len(g.trace) < 12 {
		g.trace = append(g.trace, now)
	}
	g.mu.Unlock()
}

type shot struct {
	at   time.Time
	list map[uint32]proc
}

func rates(h []shot) map[uint32]float64 {
	out := map[uint32]float64{}
	if len(h) < 2 {
		return out
	}
	a, b := h[0], h[len(h)-1]
	span := b.at.Sub(a.at).Seconds()
	for pid, p := range b.list {
		if q, ok := a.list[pid]; ok && q.Started.Equal(p.Started) && span > 0 {
			out[pid] = float64(p.Writes-min(p.Writes, q.Writes)) / span
		}
	}
	return out
}

func rank(shots []map[uint32]proc, aligned int, seconds float64, base map[uint32]float64, need float64, ok func(proc) bool) []proc {
	last := shots[len(shots)-1]
	counted := false
	for _, p := range last {
		counted = counted || p.Writes > 0
	}
	type cand struct {
		p     proc
		score float64
	}
	var list []cand
	for pid, p := range last {
		if !ok(p) {
			continue
		}
		total, active, spans := uint64(0), 0, 0
		for i := 1; i < len(shots); i++ {
			before, had := shots[i-1][pid]
			after, has := shots[i][pid]
			if !has || had && !before.Started.Equal(after.Started) {
				continue
			}
			if i <= aligned {
				spans++
			}
			d := after.Writes - min(after.Writes, before.Writes)
			total += d
			if d > 0 && i <= aligned {
				active++
			}
		}
		young := 0.0
		if age := time.Since(p.Started); age < 20*time.Second {
			young = 20
		} else if age < 2*time.Minute {
			young = 10
		}
		score := young
		if counted {
			share := 1.0
			if spans >= 3 {
				share = float64(active) / float64(spans)
			}
			if total == 0 || need > 5 && total < 50 || share < 0.4 {
				continue
			}
			fresh := min(1, float64(total)/max(seconds, 0.1)/(base[pid]+0.5)/3)
			score += share*100*fresh*fresh + float64(min(total, 20))/2
		} else if need > 5 || young == 0 {
			continue
		}
		list = append(list, cand{p, score})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].score > list[j].score })
	out := []proc{}
	for _, c := range list {
		out = append(out, c.p)
	}
	return out
}

func (g *Guard) suspect(need float64) (proc, bool) {
	g.mu.Lock()
	shots, aligned := []map[uint32]proc{g.sample}, 0
	if time.Since(g.traced) < 20*time.Second {
		shots = append(shots, g.trace...)
		aligned = len(g.trace)
	}
	base, began := g.base, g.sampled
	if len(g.trace) == 0 {
		base = rates(g.history)
	}
	g.trace = nil
	g.mu.Unlock()
	shots = append(shots, processes())
	for i := 0; i < 3; i++ {
		time.Sleep(60 * time.Millisecond)
		shots = append(shots, processes())
	}
	for try := 0; ; try++ {
		for _, p := range rank(shots, aligned, time.Since(began).Seconds(), base, need, suspectable) {
			g.mu.Lock()
			cleared := g.cleared[p.PID].Equal(p.Started) && !p.Started.IsZero()
			g.mu.Unlock()
			if !cleared && !trusted(p) {
				return p, true
			}
		}
		if need > 5 || try == 12 {
			return proc{}, false
		}
		aligned = 0
		time.Sleep(80 * time.Millisecond)
		shots = append(shots, processes())
	}
}

func (g *Guard) stillGoing() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if age := time.Since(g.caughtAt); g.caught == "" || age < 400*time.Millisecond || age > 8*time.Second {
		return false
	}
	g.still++
	return g.still >= 2
}

func (g *Guard) correct(path string) {
	g.mu.Lock()
	id := g.caught
	g.caught, g.still = "", 0
	name := ""
	for i, f := range g.frozen {
		if f.ID == id && control(f.PID, f.started, "resume") {
			name = f.Name
			if len(g.cleared) > 100 {
				g.cleared = map[uint32]time.Time{}
			}
			g.cleared[f.PID] = f.started
			g.frozen = append(g.frozen[:i:i], g.frozen[i+1:]...)
			break
		}
	}
	g.tripped = time.Time{}
	g.hits = map[string]time.Time{}
	g.mu.Unlock()
	if name != "" {
		g.store.log("info", "已放開 "+name, "凍結後檔案仍在被改寫，所以不是它，繼續尋找真正的程式", "")
	}
	g.trip(path, "短時間內有多個檔案內容變成無法辨識", 5)
}

func (g *Guard) trip(path, why string, need float64) {
	g.mu.Lock()
	if time.Since(g.tripped) < 3*time.Second {
		g.mu.Unlock()
		return
	}
	g.tripped = time.Now()
	inDrill := g.drill.Running && within(path, g.drill.dir)
	child := g.drill.child
	if !inDrill {
		g.attacked = time.Now()
		time.AfterFunc(65*time.Second, g.backupAll)
	}
	g.mu.Unlock()
	p, found := g.suspect(need)
	if inDrill && found && child != nil && p.PID != uint32(child.Process.Pid) {
		g.mu.Lock()
		g.cleared[p.PID] = p.Started
		g.tripped = time.Time{}
		g.mu.Unlock()
		g.store.log("info", "演練：排除 "+p.Name, "第一次判斷不是它，繼續尋找", "")
		return
	}
	if found && g.freeze(p, why) {
		g.mu.Lock()
		g.caught, g.caughtAt, g.still = g.frozen[0].ID, time.Now(), 0
		g.mu.Unlock()
		if !inDrill {
			g.store.mu.Lock()
			g.store.Blocked++
			g.store.mu.Unlock()
		}
		title := "疑似勒索病毒，已凍結程式"
		if inDrill {
			title = "演練：已凍結改寫檔案的程式"
		}
		g.store.log("high", title, why+"。"+p.Name+"（PID "+fmt.Sprint(p.PID)+"）", path)
		if inDrill {
			g.mu.Lock()
			g.drill.Caught = true
			g.drill.Took = time.Since(g.drill.began).Milliseconds()
			select {
			case g.drill.hit <- struct{}{}:
			default:
			}
			g.mu.Unlock()
			return
		}
	} else if need > 5 {
		g.store.log("warn", "誘餌檔案被刪除", "如果是你自己刪的可以忽略，程式會重新建立", path)
	} else {
		g.mu.Lock()
		g.tripped = time.Now().Add(-2 * time.Second)
		g.mu.Unlock()
		g.store.log("high", "疑似勒索病毒正在改寫檔案", why+"。找不到可以確定的程式，請立刻拔掉網路和外接硬碟", path)
	}
	if !inDrill {
		time.AfterFunc(5*time.Second, func() {
			g.mu.Lock()
			c := g.closing
			g.mu.Unlock()
			if !c {
				g.plant()
				g.plantAt(g.vaultBait())
			}
		})
	}
}

func (g *Guard) decide(id, do string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, f := range g.frozen {
		if f.ID != id {
			continue
		}
		ok := control(f.PID, f.started, do)
		g.frozen = append(g.frozen[:i:i], g.frozen[i+1:]...)
		if !ok {
			return errors.New("這個程式已經不在執行")
		}
		title := "已結束程式"
		if do == "resume" {
			title = "已恢復程式執行"
			go func() {
				g.store.mu.Lock()
				g.store.Allowed["run:"+strings.ToLower(f.Path)] = true
				g.store.dirty = true
				g.store.mu.Unlock()
			}()
		}
		go g.store.log("info", title, f.Name, f.Path)
		return nil
	}
	return errors.New("找不到這個程式")
}

func (g *Guard) checkStartup() {
	now := startupItems()
	hostsFile := filepath.Join(os.Getenv("SystemRoot"), `System32\drivers\etc\hosts`)
	if b, err := os.ReadFile(hostsFile); err == nil {
		now["hosts 檔案"] = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	s := g.store
	s.mu.Lock()
	before, first := s.Startup, !s.Baseline
	s.Startup, s.Baseline = now, true
	s.dirty = true
	s.mu.Unlock()
	if first {
		return
	}
	for k, v := range now {
		if old, ok := before[k]; (ok && old == v) || strings.HasSuffix(k, "：ShieldDesk") {
			continue
		}
		if k == "hosts 檔案" {
			s.log("warn", "hosts 檔案被修改", "這個檔案能把網址導向別的地方，不是你改的就要檢查", hostsFile)
			continue
		}
		s.log("warn", "有程式設定成開機自動執行", k, v)
	}
}

func (g *Guard) scanPath(p string) {
	st, err := os.Stat(p)
	if err != nil {
		g.store.log("warn", "無法掃描", "找不到這個檔案或資料夾", p)
		return
	}
	if st.Mode().IsRegular() {
		switch g.examine(p, st.Size(), true) {
		case "ok":
			g.store.log("info", "掃描完成，沒有發現問題", "已檢查偽裝手法、雲端病毒資料庫和 Microsoft Defender", p)
		}
		return
	}
	if v := filepath.VolumeName(p); v != "" && len(filepath.Clean(p)) <= len(v)+1 && !strings.EqualFold(v, os.Getenv("SystemDrive")) {
		g.scanDrive(v + `\`)
		return
	}
	n, bad := 0, 0
	filepath.WalkDir(p, func(f string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil
		}
		if n++; n > 50000 {
			return filepath.SkipAll
		}
		if i, err := e.Info(); err == nil && i.Mode().IsRegular() && g.examine(f, i.Size(), runExt[ext(f)] && n < 500) != "ok" {
			bad++
		}
		return nil
	})
	g.store.log("info", "掃描完成", fmt.Sprintf("檢查 %d 個檔案，%d 個需要處理", n, bad), p)
}

func (g *Guard) checkTasks() {
	b, err := hidden("schtasks", "/query", "/fo", "csv", "/nh").Output()
	if err != nil {
		return
	}
	now := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, `"\`) {
			continue
		}
		name, _, ok := strings.Cut(l[1:], `"`)
		if ok && !strings.HasPrefix(strings.ToLower(name), `\microsoft\`) {
			now[name] = true
		}
	}
	if len(now) == 0 {
		return
	}
	s := g.store
	s.mu.Lock()
	old := s.Tasks
	s.Tasks, s.dirty = now, true
	s.mu.Unlock()
	if old == nil {
		return
	}
	for n := range now {
		if !old[n] {
			s.log("warn", "新增了工作排程", "木馬常用排程讓自己重新啟動。不是你安裝的程式就要檢查："+n, "")
		}
	}
}

func (g *Guard) scanAll() {
	g.mu.Lock()
	if g.busy {
		g.mu.Unlock()
		return
	}
	g.busy = true
	g.mu.Unlock()
	n, bad := 0, 0
	for _, d := range g.dirs {
		filepath.WalkDir(d, func(p string, e os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if e.IsDir() {
				if skip(p + `\`) {
					return filepath.SkipDir
				}
				return nil
			}
			i, err := e.Info()
			if err != nil || !i.Mode().IsRegular() || !interesting(p) {
				return nil
			}
			n++
			if g.inspect(p, i.Size()) != "ok" {
				bad++
			}
			time.Sleep(2 * time.Millisecond)
			return nil
		})
	}
	g.store.log("info", "掃描完成", fmt.Sprintf("檢查 %d 個檔案，%d 個需要處理", n, bad), "")
	g.mu.Lock()
	g.busy = false
	g.mu.Unlock()
}

const drillName = "資安防護台演練"

func (g *Guard) runDrill() {
	g.mu.Lock()
	if g.drill.Running {
		g.mu.Unlock()
		return
	}
	g.tripped = time.Time{}
	g.drill = Drill{Running: true, hit: make(chan struct{}, 1)}
	base := g.dirs[len(g.dirs)-1]
	g.mu.Unlock()
	fail := func(m string) {
		g.mu.Lock()
		g.drill.Running, g.drill.Done, g.drill.Error = false, true, m
		g.mu.Unlock()
	}
	dir := filepath.Join(base, drillName+"-"+newID()[:6])
	if os.Mkdir(dir, 0o755) != nil {
		fail("無法建立演練資料夾。若已開啟受控資料夾存取，請允許資安防護台")
		return
	}
	defer os.RemoveAll(dir)
	const total = 30
	good := map[string][32]byte{}
	for i := 1; i <= total; i++ {
		p := filepath.Join(dir, drillFile(i))
		b := []byte("PK\x03\x04" + strings.Repeat("演練用文件內容 ", 40))
		os.WriteFile(p, b, 0o644)
		good[p] = sha256.Sum256(b)
		g.vault.save(p)
		if i%6 == 4 {
			g.mu.Lock()
			g.canary[key(p)] = good[p]
			g.mu.Unlock()
		}
	}
	time.Sleep(2500 * time.Millisecond)
	exe, _ := os.Executable()
	c := hidden(exe, "-drill", dir)
	g.mu.Lock()
	g.drill.dir, g.drill.Total, g.drill.began, g.tripped = dir, total, time.Now(), time.Time{}
	err := c.Start()
	g.drill.child = c
	hit := g.drill.hit
	g.mu.Unlock()
	if err != nil {
		fail("無法啟動演練程式")
		return
	}
	ended := make(chan struct{})
	go func() { c.Wait(); close(ended) }()
	select {
	case <-hit:
	case <-ended:
		time.Sleep(time.Second)
	case <-time.After(20 * time.Second):
	}
	c.Process.Kill()
	<-ended
	intact := func(p string) bool {
		b, err := os.ReadFile(p)
		return err == nil && sha256.Sum256(b) == good[p]
	}
	lost, saved := 0, 0
	for p := range good {
		if intact(p) {
			continue
		}
		lost++
		if g.vault.restore(p) == nil && intact(p) {
			saved++
		}
	}
	g.vault.forget(dir)
	g.mu.Lock()
	for p := range good {
		delete(g.canary, key(p))
	}
	keep := g.frozen[:0]
	for _, f := range g.frozen {
		if f.PID != uint32(c.Process.Pid) {
			keep = append(keep, f)
		}
	}
	g.frozen = keep
	for p := range g.pending {
		if within(p, dir) {
			delete(g.pending, p)
		}
	}
	g.hits = map[string]time.Time{}
	g.drill.Saved, g.drill.Lost, g.drill.Running, g.drill.Done = saved, lost, false, true
	g.mu.Unlock()
	g.store.log("info", "勒索演練結束", fmt.Sprintf("%d 個測試檔案，擋下時損失 %d 個，從備份救回 %d 個", total, lost, saved), "")
}

func drillFile(i int) string { return fmt.Sprintf("演練文件%02d.docx", i) }

func drillChild(dir string) {
	if !strings.HasPrefix(filepath.Base(dir), drillName+"-") {
		return
	}
	for i := 1; i <= 30; i++ {
		p := filepath.Join(dir, drillFile(i))
		if _, err := os.Stat(p); err != nil {
			return
		}
		os.WriteFile(p, []byte(strings.Repeat("這是資安防護台的演練內容，不是真正的加密。\n", 20)), 0o644)
		time.Sleep(200 * time.Millisecond)
	}
}

func (g *Guard) dropTest() error {
	p := filepath.Join(g.dirs[0], "成績單.pdf.exe")
	if _, err := os.Stat(p); err == nil {
		return errors.New("測試檔已經存在")
	}
	return os.WriteFile(p, []byte("MZ 資安防護台測試檔，沒有任何功能，也無法執行。"), 0o644)
}
