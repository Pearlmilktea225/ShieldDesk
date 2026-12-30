package main

import (
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type brand struct {
	name string
	keys map[string]bool
	good *regexp.Regexp
}

var brandList = []brand{
	{"Google", set("google gmail youtube"), regexp.MustCompile(`^(google\.(com|co|[a-z]{2})(\.[a-z]{2})?|gmail\.com|youtube\.com|withgoogle\.com)$`)},
	{"Apple", set("apple icloud appleid"), regexp.MustCompile(`^(apple|icloud)\.com$`)},
	{"LINE", set("line"), regexp.MustCompile(`^(line\.me|line\.biz|linecorp\.com|line-scdn\.net)$`)},
	{"Facebook", set("facebook messenger"), regexp.MustCompile(`^(facebook|messenger|fb)\.com$`)},
	{"Instagram", set("instagram"), regexp.MustCompile(`^instagram\.com$`)},
	{"Microsoft", set("microsoft outlook office365"), regexp.MustCompile(`^(microsoft|outlook|office|microsoftonline)\.com$`)},
	{"Netflix", set("netflix"), regexp.MustCompile(`^netflix\.com$`)},
	{"PayPal", set("paypal"), regexp.MustCompile(`^paypal\.com$`)},
	{"蝦皮", set("shopee"), regexp.MustCompile(`^shopee\.(tw|com|sg|co\.th|co\.id|vn|ph|com\.my|com\.br)$`)},
	{"Discord", set("discord"), regexp.MustCompile(`^(discord\.com|discord\.gg|discordapp\.com)$`)},
	{"Steam", set("steamcommunity steampowered"), regexp.MustCompile(`^(steamcommunity|steampowered)\.com$`)},
	{"Roblox", set("roblox"), regexp.MustCompile(`^roblox\.com$`)},
}

var (
	twoPart = regexp.MustCompile(`^(com|org|net|gov|edu|idv|co|ac|go|or|ne|game|club)\.[a-z]{2}$`)
	govEnd  = regexp.MustCompile(`(^|\.)gov(\.[a-z]{2})?$`)
	numeric = regexp.MustCompile(`^\d+(\.\d+){3}$`)
	plainer = strings.NewReplacer("0", "o", "1", "l", "3", "e", "5", "s", "rn", "m", "vv", "w")
)

func near(a, b string) bool {
	if d := len(a) - len(b); d > 1 || d < -1 {
		return false
	}
	i, j := 0, 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	for j < len(a)-i && j < len(b)-i && a[len(a)-1-j] == b[len(b)-1-j] {
		j++
	}
	return len(a)-i-j <= 1 && len(b)-i-j <= 1
}

func judgeLink(raw string) (string, string) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", ""
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if u.User != nil {
		return h, "@ 前面的文字是假的，實際會前往 " + h
	}
	if numeric.MatchString(h) {
		if strings.HasPrefix(h, "127.") || strings.HasPrefix(h, "10.") || strings.HasPrefix(h, "192.168.") {
			return "", ""
		}
		return h, "用數字位址隱藏網站名稱"
	}
	p := strings.Split(h, ".")
	if len(p) < 2 {
		return "", ""
	}
	n := 2
	if len(p) > 2 && twoPart.MatchString(strings.Join(p[len(p)-2:], ".")) {
		n = 3
	}
	main := strings.Join(p[len(p)-n:], ".")
	words := strings.FieldsFunc(h, func(r rune) bool { return r == '.' || r == '-' })
	for _, b := range brandList {
		if b.good.MatchString(main) {
			continue
		}
		for _, x := range words {
			hit := b.keys[x]
			if !hit {
				for k := range b.keys {
					c := plainer.Replace(x)
					hit = hit || len(k) > 4 && (c == k || len(k) > 5 && near(c, k))
				}
			}
			if hit {
				return h, "冒用 " + b.name + " 的名稱，真正的網站是 " + main
			}
		}
	}
	for _, x := range words {
		if x == "gov" && !govEnd.MatchString(h) {
			return h, "假裝政府網站，真正的網站是 " + main
		}
	}
	return h, ""
}

func clipboardText() string {
	open := user32.NewProc("OpenClipboard")
	if r, _, _ := open.Call(0); r == 0 {
		return ""
	}
	defer user32.NewProc("CloseClipboard").Call()
	h, _, _ := user32.NewProc("GetClipboardData").Call(13)
	if h == 0 {
		return ""
	}
	n, _, _ := kernel32.NewProc("GlobalSize").Call(h)
	if n < 2 || n > 1<<14 {
		return ""
	}
	out := make([]uint16, n/2)
	p, _, _ := kernel32.NewProc("GlobalLock").Call(h)
	if p == 0 {
		return ""
	}
	kernel32.NewProc("RtlMoveMemory").Call(uintptr(unsafe.Pointer(&out[0])), p, n/2*2)
	kernel32.NewProc("GlobalUnlock").Call(h)
	return syscall.UTF16ToString(out)
}

var linkIn = regexp.MustCompile(`(?i)https?://[^\s"<>，。、）」]+`)

func (g *Guard) watchClipboard() {
	seq := user32.NewProc("GetClipboardSequenceNumber")
	last, _, _ := seq.Call()
	for range time.Tick(700 * time.Millisecond) {
		now, _, _ := seq.Call()
		if now == last {
			continue
		}
		last = now
		g.store.mu.Lock()
		on := g.store.Clipboard
		g.store.mu.Unlock()
		if !on {
			continue
		}
		link := linkIn.FindString(clipboardText())
		if link == "" {
			continue
		}
		host, why := judgeLink(link)
		if host == "" {
			continue
		}
		if why == "" && lookupHost(host) == "blocked" {
			why = "已列入 Cloudflare 惡意網站名單"
		}
		if why != "" {
			g.store.log("high", "剛複製的網址不要打開", why, host)
		}
	}
}
