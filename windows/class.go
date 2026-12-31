package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	classPort = "47810"
	classMax  = 80
)

var classActs = map[string]string{
	"guard": "開啟即時防護", "autostart": "開啟開機時自動執行", "backup": "開啟檔案備份", "clipboard": "開啟複製網址檢查",
	"scan": "掃描資料夾", "drill": "執行勒索演練", "check": "執行自我檢查",
	"fix:realtime": "開啟即時防毒", "fix:sigage": "更新病毒碼", "fix:firewall": "開啟防火牆", "fix:dns": "開啟惡意網址過濾", "fix:rdp": "關閉遠端桌面", "fix:smb1": "關閉舊版檔案共用 SMB1",
	"fix:net": "開啟網路保護", "fix:cfa": "開啟受控資料夾存取", "fix:pua": "封鎖可能不需要的程式", "fix:ext": "顯示副檔名",
}

var classEasy = set("guard autostart backup scan drill check fix:ext")

type ClassCmd struct {
	ID   string `json:"id"`
	Act  string `json:"act"`
	Text string `json:"text"`
	Time int64  `json:"time"`
}

type ClassStatus struct {
	Version   string          `json:"version"`
	Guard     bool            `json:"guard"`
	Autostart bool            `json:"autostart"`
	Backup    bool            `json:"backup"`
	Clipboard bool            `json:"clipboard"`
	Danger    int             `json:"danger"`
	Frozen    int             `json:"frozen"`
	Drill     string          `json:"drill"`
	Harden    map[string]bool `json:"harden"`
	Failed    []string        `json:"failed"`
	Checked   bool            `json:"checked"`
	Easy      bool            `json:"easy"`
}

type ClassResult struct {
	ID   string `json:"id"`
	Act  string `json:"act"`
	Done string `json:"done"`
}

type Pupil struct {
	ID     string      `json:"id"`
	Name   string      `json:"name"`
	Seen   int64       `json:"seen"`
	Status ClassStatus `json:"status"`
	Last   string      `json:"last"`
	token  string
	ip     string
	queue  []ClassCmd
}

type Class struct {
	mu      sync.Mutex
	s       *server
	role    string
	code    string
	step    int
	srv     *http.Server
	pupils  map[string]*Pupil
	closing bool
	title   string
	beacon  net.PacketConn
	found   []Found

	name    string
	easy    bool
	token   string
	addr    string
	client  *http.Client
	stop    chan struct{}
	online  bool
	lost    string
	asks    []ClassCmd
	message string
	results []ClassResult
	checks  []Check
	checked bool
	tries   int
	locked  time.Time
}

var codeText = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

func makeCode(ip net.IP, print []byte) string {
	b := append(append([]byte{}, ip.To4()...), print[:6]...)
	t := codeText.EncodeToString(b)
	return t[:4] + "-" + t[4:8] + "-" + t[8:12] + "-" + t[12:]
}

func readCode(s string) (string, []byte, error) {
	s = strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1").Replace(strings.ToUpper(s))
	b, err := codeText.DecodeString(s)
	if err != nil || len(b) != 10 {
		return "", nil, errors.New("群組代碼不正確，請再核對一次")
	}
	ip := net.IP(b[:4])
	if !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !sameNetwork(ip) {
		return "", nil, errors.New("群組代碼不正確，請再核對一次")
	}
	return net.JoinHostPort(ip.String(), classPort), b[4:], nil
}

func sameNetwork(ip net.IP) bool {
	list, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok && n.Contains(ip) {
			return true
		}
	}
	return false
}

func localIP() net.IP {
	if c, err := net.Dial("udp4", "1.1.1.1:53"); err == nil {
		defer c.Close()
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok && !a.IP.IsLoopback() {
			return a.IP.To4()
		}
	}
	list, _ := net.InterfaceAddrs()
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			return n.IP.To4()
		}
	}
	name, _ := os.Hostname()
	ips, _ := net.LookupIP(name)
	for _, x := range ips {
		if x.To4() != nil && !x.IsLoopback() {
			return x.To4()
		}
	}
	return nil
}

func cleanText(s string, n int) string {
	out := []rune{}
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if out = append(out, r); len(out) == n {
			break
		}
	}
	return string(out)
}

func derive(pass string, salt []byte) string {
	k, _ := pbkdf2.Key(sha256.New, pass, salt, 300000, 32)
	return hex.EncodeToString(k)
}

func (c *Class) unlock(pass string) error {
	st := c.s.store
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Now().Before(c.locked) {
		return errors.New("輸入錯誤太多次，請一分鐘後再試")
	}
	st.mu.Lock()
	salt, hash := st.DevSalt, st.DevHash
	st.mu.Unlock()
	if hash == "" {
		if len([]rune(pass)) < 8 {
			return errors.New("第一次使用請設定至少 8 個字元的開發者密碼")
		}
		salt = newID() + newID()
		hash = derive(pass, []byte(salt))
		st.mu.Lock()
		st.DevSalt, st.DevHash, st.dirty = salt, hash, true
		st.mu.Unlock()
		return nil
	}
	if subtle.ConstantTimeCompare([]byte(derive(pass, []byte(salt))), []byte(hash)) != 1 {
		if c.tries++; c.tries >= 5 {
			c.tries, c.locked = 0, time.Now().Add(time.Minute)
		}
		return errors.New("開發者密碼不正確")
	}
	c.tries = 0
	return nil
}

func hostName() string {
	n, _ := os.Hostname()
	return cleanText(n, 20)
}

func (c *Class) open(pass, title string) error {
	c.mu.Lock()
	busy := c.role != ""
	c.mu.Unlock()
	if busy {
		return errors.New("請先離開目前的群組")
	}
	if err := c.unlock(pass); err != nil {
		return err
	}
	ip := localIP()
	if ip == nil {
		return errors.New("沒有連上網路，無法開課")
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	t := x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, &t, &t, &k.PublicKey, k)
	if err != nil {
		return err
	}
	l, err := tls.Listen("tcp4", net.JoinHostPort(ip.String(), classPort), &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}})
	if err != nil {
		return errors.New("無法開課，連接埠 " + classPort + " 正在使用中")
	}
	sum := sha256.Sum256(der)
	m := http.NewServeMux()
	m.HandleFunc("POST /join", c.onJoin)
	m.HandleFunc("POST /sync", c.onSync)
	m.HandleFunc("POST /leave", c.onLeave)
	srv := &http.Server{Handler: m, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	c.mu.Lock()
	if c.role != "" {
		c.mu.Unlock()
		l.Close()
		return errors.New("請先離開目前的群組")
	}
	if title = cleanText(title, 30); title == "" {
		title = hostName()
	}
	c.title = title
	if u, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", findPort)); err == nil {
		c.beacon = u
		go announce(u, title, sum[:])
	}
	c.role, c.code, c.step, c.pupils, c.srv = "teacher", makeCode(ip, sum[:]), 0, map[string]*Pupil{}, srv
	c.mu.Unlock()
	go srv.Serve(l)
	c.s.store.log("info", "已進入開發者模式", "這台電腦變成接收端，按下加入的電腦才會出現", "")
	return nil
}

func body(rw http.ResponseWriter, r *http.Request, v any) bool {
	if json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(v) != nil {
		http.Error(rw, "", 400)
		return false
	}
	return true
}

func (c *Class) onJoin(rw http.ResponseWriter, r *http.Request) {
	var q struct{ Name string }
	if !body(rw, r, &q) {
		return
	}
	q.Name = cleanText(q.Name, 20)
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	c.mu.Lock()
	defer c.mu.Unlock()
	same := 0
	now := time.Now().UnixMilli()
	for k, p := range c.pupils {
		if p.ip == ip {
			if p.Name == q.Name && now-p.Seen > 6000 {
				delete(c.pupils, k)
				continue
			}
			same++
		}
	}
	if c.closing || q.Name == "" || len(c.pupils) >= classMax || same >= 4 {
		http.Error(rw, "", 409)
		return
	}
	p := &Pupil{ID: newID(), Name: q.Name, Seen: now, token: newID() + newID(), ip: ip}
	c.pupils[p.token] = p
	json.NewEncoder(rw).Encode(map[string]string{"token": p.token})
}

func trimStatus(s *ClassStatus) {
	s.Version = cleanText(s.Version, 12)
	s.Drill = cleanText(s.Drill, 30)
	h := map[string]bool{}
	for k, v := range s.Harden {
		if classActs["fix:"+k] != "" || k == "updatedays" {
			h[k] = v
		}
	}
	s.Harden = h
	if len(s.Failed) > 20 {
		s.Failed = s.Failed[:20]
	}
	for i := range s.Failed {
		s.Failed[i] = cleanText(s.Failed[i], 24)
	}
}

func (c *Class) onSync(rw http.ResponseWriter, r *http.Request) {
	var q struct {
		Token   string
		Status  ClassStatus
		Results []ClassResult
	}
	if !body(rw, r, &q) {
		return
	}
	trimStatus(&q.Status)
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.pupils[q.Token]
	if p == nil {
		http.Error(rw, "", 401)
		return
	}
	p.Seen, p.Status = time.Now().UnixMilli(), q.Status
	for _, x := range q.Results {
		if t := classActs[x.Act]; t != "" {
			p.Last = t + "：" + map[string]string{"ok": "已完成", "no": "學生拒絕", "late": "沒有回應"}[x.Done]
			if x.Done != "ok" && x.Done != "no" && x.Done != "late" {
				p.Last = t + "：沒有成功"
			}
		}
	}
	list := p.queue
	p.queue = nil
	if list == nil {
		list = []ClassCmd{}
	}
	json.NewEncoder(rw).Encode(map[string]any{"step": c.step, "cmds": list})
}

func (c *Class) onLeave(rw http.ResponseWriter, r *http.Request) {
	var q struct{ Token string }
	if body(rw, r, &q) {
		c.mu.Lock()
		delete(c.pupils, q.Token)
		c.mu.Unlock()
	}
}

func (c *Class) send(ids []string, act, text string) error {
	text = cleanText(text, 200)
	if classActs[act] == "" && (act != "say" || text == "") {
		return errors.New("沒有這個動作")
	}
	want := map[string]bool{}
	for _, i := range ids {
		want[i] = true
	}
	n := 0
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.role != "teacher" {
		return errors.New("不在開發者模式")
	}
	for _, p := range c.pupils {
		if want[p.ID] && len(p.queue) < 10 {
			p.queue = append(p.queue, ClassCmd{ID: newID(), Act: act, Text: text})
			if act != "say" {
				p.Last = classActs[act] + "：等待中"
			}
			n++
		}
	}
	if n == 0 {
		return errors.New("先選取至少一位學生")
	}
	return nil
}

func (c *Class) kick(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, p := range c.pupils {
		if p.ID == id {
			delete(c.pupils, k)
		}
	}
}

func (c *Class) post(path string, in, out any) (int, error) {
	b, _ := json.Marshal(in)
	c.mu.Lock()
	cl, addr := c.client, c.addr
	c.mu.Unlock()
	if cl == nil {
		return 0, errors.New("已離開")
	}
	r, err := cl.Post("https://"+addr+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	defer r.Body.Close()
	if r.StatusCode == 200 && out != nil {
		err = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(out)
	}
	return r.StatusCode, err
}

func (c *Class) find() []Found {
	c.mu.Lock()
	idle := c.role == ""
	c.mu.Unlock()
	if !idle {
		return []Found{}
	}
	list := search(1600 * time.Millisecond)
	c.mu.Lock()
	c.found = list
	c.mu.Unlock()
	return list
}

func (c *Class) join(id, code, name string, easy bool) error {
	var addr string
	var print []byte
	if id != "" {
		c.mu.Lock()
		for _, f := range c.found {
			if f.ID == id {
				addr, print = f.addr, f.print
			}
		}
		c.mu.Unlock()
		if addr == "" {
			return errors.New("這個群組已經不在，請重新尋找")
		}
	} else {
		var err error
		if addr, print, err = readCode(code); err != nil {
			return err
		}
	}
	if name = cleanText(name, 20); name == "" {
		name = hostName()
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 0 {
			return errors.New("no certificate")
		}
		sum := sha256.Sum256(s.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(sum[:len(print)], print) != 1 {
			return errors.New("code mismatch")
		}
		return nil
	}}
	c.mu.Lock()
	if c.role != "" {
		c.mu.Unlock()
		return errors.New("請先離開目前的群組")
	}
	c.role, c.addr, c.name, c.easy = "joining", addr, name, easy
	c.client = &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c.mu.Unlock()
	var a struct{ Token string }
	status, err := c.post("/join", map[string]string{"name": name}, &a)
	if err != nil || status != 200 || a.Token == "" {
		c.reset()
		switch {
		case err != nil && strings.Contains(err.Error(), "code mismatch"):
			return errors.New("老師的電腦身分不符，請重新尋找群組")
		case status == 409:
			return errors.New("群組人數已滿或名稱無效")
		}
		return errors.New("連不上老師的電腦。確認兩台在同一個網路，老師的防火牆也允許連線")
	}
	stop := make(chan struct{})
	c.mu.Lock()
	c.role, c.token, c.stop, c.online, c.lost, c.step = "student", a.Token, stop, true, "", 0
	c.mu.Unlock()
	c.s.store.log("info", "已加入群組", "老師可以看到防護狀態，要更改設定時會詢問你", "")
	go func() {
		c.s.hmu.Lock()
		if c.s.harden == nil {
			c.s.setHarden(readHarden())
		}
		c.s.hmu.Unlock()
	}()
	go c.follow(stop)
	return nil
}

func (c *Class) reset() {
	c.mu.Lock()
	if c.client != nil {
		c.client.CloseIdleConnections()
	}
	if c.stop != nil {
		close(c.stop)
	}
	srv, udp := c.srv, c.beacon
	c.beacon, c.found = nil, nil
	c.role, c.code, c.token, c.addr, c.client, c.stop, c.srv = "", "", "", "", nil, nil, nil
	c.pupils, c.asks, c.message, c.results, c.checks, c.checked, c.online, c.closing, c.step = nil, nil, "", nil, nil, false, false, false, 0
	c.mu.Unlock()
	if srv != nil {
		srv.Close()
	}
	if udp != nil {
		udp.Close()
	}
}

func (c *Class) leave() {
	c.mu.Lock()
	role, token := c.role, c.token
	c.mu.Unlock()
	if role == "student" {
		done := make(chan struct{})
		go func() {
			c.post("/leave", map[string]string{"token": token}, nil)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
		}
	}
	if role == "teacher" {
		c.mu.Lock()
		some := len(c.pupils) > 0
		c.pupils, c.closing = map[string]*Pupil{}, true
		c.mu.Unlock()
		if some {
			time.Sleep(2600 * time.Millisecond)
		}
	}
	c.reset()
	if role == "teacher" {
		c.s.store.log("info", "已離開開發者模式", "所有學生的連線都已結束", "")
	} else if role == "student" {
		c.s.store.log("info", "已離開群組", "", "")
	}
}

func (c *Class) status() ClassStatus {
	g, st := c.s.guard, c.s.store
	x := ClassStatus{Version: version, Autostart: autostart(), Harden: map[string]bool{}, Failed: []string{}}
	g.mu.Lock()
	x.Guard, x.Frozen = g.on && len(g.broken) == 0, len(g.frozen)
	if g.drill.Running {
		x.Drill = "演練中"
	} else if g.drill.Done && g.drill.Error == "" {
		x.Drill = "未攔截"
		if g.drill.Caught {
			x.Drill = "攔截成功"
		}
	}
	began := g.began.UnixMilli()
	g.mu.Unlock()
	g.vault.mu.Lock()
	x.Backup = g.vault.On && !g.vault.full
	g.vault.mu.Unlock()
	st.mu.Lock()
	x.Clipboard = st.Clipboard
	for _, e := range st.Events {
		if e.Level == "high" && e.Time > began && !strings.HasPrefix(e.Title, "演練") {
			x.Danger++
		}
	}
	st.mu.Unlock()
	if c.s.hmu.TryLock() {
		for k, v := range c.s.harden {
			switch t := v.(type) {
			case bool:
				x.Harden[k] = t
			case float64:
				x.Harden[k] = k == "sigage" && t <= 3 || k == "updatedays" && t <= 35
			}
		}
		c.s.hmu.Unlock()
	}
	c.mu.Lock()
	x.Easy, x.Checked = c.easy, c.checked
	for _, k := range c.checks {
		if k.Result != "ok" {
			x.Failed = append(x.Failed, k.Name)
		}
	}
	c.mu.Unlock()
	return x
}

func (c *Class) follow(stop chan struct{}) {
	misses := 0
	for {
		select {
		case <-stop:
			return
		case <-time.After(2 * time.Second):
		}
		st := c.status()
		now := time.Now().UnixMilli()
		c.mu.Lock()
		if c.stop != stop {
			c.mu.Unlock()
			return
		}
		keep := c.asks[:0]
		for _, a := range c.asks {
			if now-a.Time > 120000 {
				c.results = append(c.results, ClassResult{a.ID, a.Act, "late"})
			} else {
				keep = append(keep, a)
			}
		}
		c.asks = keep
		res := append([]ClassResult{}, c.results...)
		token := c.token
		c.mu.Unlock()
		var a struct {
			Step int
			Cmds []ClassCmd
		}
		code, err := c.post("/sync", map[string]any{"token": token, "status": st, "results": res}, &a)
		c.mu.Lock()
		if c.stop != stop {
			c.mu.Unlock()
			return
		}
		if err != nil || code != 200 {
			misses++
			c.online = false
			gone := code == 401 || misses > 30
			c.mu.Unlock()
			if gone {
				c.reset()
				c.mu.Lock()
				c.lost = "群組已結束，連線已經中斷。"
				c.mu.Unlock()
				c.s.store.log("info", "群組已結束", "", "")
				return
			}
			continue
		}
		misses = 0
		c.online, c.step = true, max(0, min(a.Step, 50))
		c.results = c.results[len(res):]
		easy := c.easy
		c.mu.Unlock()
		for _, x := range a.Cmds {
			if x.Act == "say" {
				t := cleanText(x.Text, 200)
				c.mu.Lock()
				c.message = t
				c.mu.Unlock()
				notify("老師的訊息", t)
				continue
			}
			if classActs[x.Act] == "" {
				continue
			}
			x.Text, x.Time = classActs[x.Act], now
			if easy && classEasy[x.Act] {
				go c.perform(x)
				continue
			}
			c.mu.Lock()
			if len(c.asks) < 10 {
				c.asks = append(c.asks, x)
			}
			c.mu.Unlock()
			notify("老師想更改設定", x.Text+"。打開資安防護台決定是否允許")
		}
	}
}

func (c *Class) answer(id string, yes bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, a := range c.asks {
		if a.ID != id {
			continue
		}
		c.asks = append(c.asks[:i:i], c.asks[i+1:]...)
		if yes {
			go c.perform(a)
		} else {
			c.results = append(c.results, ClassResult{a.ID, a.Act, "no"})
		}
		return nil
	}
	return errors.New("這個要求已經過期")
}

func (c *Class) perform(x ClassCmd) {
	c.s.store.log("info", "老師協助更改設定", classActs[x.Act], "")
	var err error
	if x.Act == "check" {
		list := c.s.guard.selfCheck()
		c.mu.Lock()
		c.checks, c.checked = list, true
		c.mu.Unlock()
	} else if id, ok := strings.CutPrefix(x.Act, "fix:"); ok {
		if err = applyFix(id, true); err == nil {
			c.s.hmu.Lock()
			c.s.setHarden(readHarden())
			c.s.hmu.Unlock()
		}
	} else {
		err = c.s.do(x.Act, "", true)
	}
	done := "ok"
	if err != nil {
		done = "bad"
	}
	c.mu.Lock()
	if c.role == "student" {
		c.results = append(c.results, ClassResult{x.ID, x.Act, done})
	}
	c.mu.Unlock()
}

func (c *Class) state() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := map[string]any{"role": c.role, "step": c.step, "lost": c.lost}
	switch c.role {
	case "teacher":
		list := []Pupil{}
		now := time.Now().UnixMilli()
		for _, p := range c.pupils {
			q := *p
			q.Seen = (now - p.Seen) / 8000
			list = append(list, q)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].Name != list[j].Name {
				return list[i].Name < list[j].Name
			}
			return list[i].ID < list[j].ID
		})
		m["code"], m["title"], m["pupils"] = c.code, c.title, list
	case "student":
		m["name"], m["online"], m["easy"], m["message"] = c.name, c.online, c.easy, c.message
		m["asks"] = append([]ClassCmd{}, c.asks...)
	}
	return m
}

type classCall struct {
	Act, ID, Code, Name, Pass, Do, Text string
	IDs                                 []string
	On                                  bool
	Step                                int
}

func (c *Class) call(q classCall) error {
	switch q.Act {
	case "open":
		return c.open(q.Pass, q.Name)
	case "join":
		return c.join(q.ID, q.Code, q.Name, q.On)
	case "leave":
		c.leave()
	case "send":
		return c.send(q.IDs, q.Do, q.Text)
	case "kick":
		for _, i := range q.IDs {
			c.kick(i)
		}
	case "answer":
		if len(q.IDs) == 1 {
			return c.answer(q.IDs[0], q.On)
		}
	case "read":
		c.mu.Lock()
		c.message = ""
		c.mu.Unlock()
	case "easy":
		c.mu.Lock()
		c.easy = q.On
		c.mu.Unlock()
	case "step":
		c.mu.Lock()
		if c.role == "teacher" {
			c.step = max(0, min(q.Step, 50))
		}
		c.mu.Unlock()
	}
	return nil
}
