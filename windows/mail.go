package main

import (
	"bytes"
	"encoding/base64"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

type Finding struct {
	Level  string `json:"level"`
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

type Letter struct {
	Mail    bool      `json:"mail"`
	From    string    `json:"from"`
	Subject string    `json:"subject"`
	Hosts   []string  `json:"hosts"`
	List    []Finding `json:"list"`
	plain   strings.Builder
	links   [][2]string
	files   []string
}

var (
	anchor   = regexp.MustCompile(`(?is)<a\s[^>]*?href\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)[^>]*>(.*?)</a>`)
	formTag  = regexp.MustCompile(`(?i)<(form|input)\s`)
	anyTag   = regexp.MustCompile(`(?s)<style.*?</style>|<script.*?</script>|<[^>]*>`)
	domainIn = regexp.MustCompile(`(?i)(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})`)
	bareLink = regexp.MustCompile(`(?i)(?:https?://|\bwww\.)[^\s"'<>，。、）」]+|\b(?:[a-z0-9-]+\.)+(?:com|net|org|tw|cc|top|xyz|vip|shop|site|online|icu|info|club|me|io|app|link|live|cn|ru)(?:/[^\s"'<>，。、）」]*)?`)
	shortUrl = regexp.MustCompile(`^(bit\.ly|tinyurl\.com|t\.co|is\.gd|reurl\.cc|ppt\.cc|lihi\d?\.(cc|com|tv)|pse\.is|cutt\.ly|rb\.gy)$`)
	warning  = regexp.MustCompile(`勿|不要|不會|別|不可|切莫`)
	phrases  = []struct {
		name, why string
		re        *regexp.Regexp
	}{
		{"要求提供驗證碼或密碼", "正當的公司不會請你把驗證碼、密碼或提款卡交給別人", regexp.MustCompile(`(?i)(提供|告訴|傳給|回傳|回覆|給我|交付|寄出|寄送).{0,8}(驗證碼|密碼|提款卡|金融卡|存摺)|(驗證碼|密碼|提款卡|金融卡|存摺).{0,6}(傳給|告訴|給我|回傳|寄給|寄到)`)},
		{"要求匯款或購買點數", "用電話向本人確認，不要照訊息上的帳號付款", regexp.MustCompile(`(?i)匯款|轉帳到|遊戲點數|點數卡|代買|gift card|wire transfer|bitcoin|usdt|虛擬貨幣|比特幣`)},
		{"製造時間壓力", "催促是為了讓你來不及查證", regexp.MustCompile(`(?i)(\d+|二十四|四十八)\s*(小時|分鐘)內|立即(驗證|處理|點擊|更新|確認)|即將(停用|停權|失效|到期|刪除)|最後通知|逾期|urgent|immediately|within \d+ hours|suspended|will be (closed|deleted|disabled)`)},
		{"帳號或付款異常", "不要點訊息裡的連結，自己打開官方 App 確認", regexp.MustCompile(`(?i)帳(號|戶).{0,8}(異常|凍結|停用|停權|鎖定|驗證)|付款失敗|扣款失敗|包裹.{0,10}(無法|失敗|補|未)|罰單|未繳|verify your account|unusual (activity|sign)|payment (failed|declined)`)},
		{"中獎、投資或高薪", "保證獲利和不用面試的高薪幾乎都是詐騙", regexp.MustCompile(`(?i)中獎|恭喜.{0,8}(獲得|抽中)|保證獲利|穩賺|飆股|老師帶|日領|日薪.{0,6}\d{4,}|在家.{0,4}(兼職|賺)|you (have )?won|lottery|guaranteed (return|profit)`)},
		{"要求加入陌生帳號", "把對話帶到別的地方，是投資和交友詐騙的常見步驟", regexp.MustCompile(`(?i)加.{0,6}(line|賴|telegram|飛機|whatsapp).{0,12}(id|好友|@|：|:)|加我好友|line\.me/(ti|r)/`)},
	}
)

func decodeText(b []byte, charset string) string {
	page := map[string]uintptr{"big5": 950, "gb2312": 936, "gbk": 936, "gb18030": 54936, "iso-8859-1": 28591, "windows-1252": 1252, "shift_jis": 932, "iso-2022-jp": 50220, "euc-kr": 949}[strings.ToLower(strings.Trim(charset, `" `))]
	if page == 0 && !utf8.Valid(b) {
		page = 950
	}
	if page == 0 || len(b) == 0 {
		return string(b)
	}
	u := make([]uint16, len(b)+1)
	n, _, _ := kernel32.NewProc("MultiByteToWideChar").Call(page, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)))
	if n == 0 {
		return strings.ToValidUTF8(string(b), "")
	}
	return syscall.UTF16ToString(u[:n])
}

var words = mime.WordDecoder{CharsetReader: func(charset string, r io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(r)
	return strings.NewReader(decodeText(b, charset)), err
}}

func headerText(s string) string {
	if t, err := words.DecodeHeader(s); err == nil {
		return t
	}
	return s
}

func (l *Letter) add(level, name, detail string) {
	for _, f := range l.List {
		if f.Name == name && f.Detail == detail {
			return
		}
	}
	if len(l.List) < 40 {
		l.List = append(l.List, Finding{level, name, detail})
	}
}

func (l *Letter) part(kind, transfer, disposition string, r io.Reader, depth int) {
	media, params, err := mime.ParseMediaType(kind)
	if err != nil {
		media = "text/plain"
	}
	if strings.HasPrefix(media, "multipart/") && params["boundary"] != "" && depth < 8 {
		m := multipart.NewReader(r, params["boundary"])
		for i := 0; i < 100; i++ {
			p, err := m.NextRawPart()
			if err != nil {
				return
			}
			l.part(p.Header.Get("Content-Type"), p.Header.Get("Content-Transfer-Encoding"), p.Header.Get("Content-Disposition"), p, depth+1)
		}
		return
	}
	name := params["name"]
	where, extra, _ := mime.ParseMediaType(disposition)
	if extra["filename"] != "" {
		name = extra["filename"]
	}
	if name != "" || where == "attachment" {
		l.files = append(l.files, headerText(name))
		return
	}
	if media != "" && !strings.HasPrefix(media, "text/") {
		return
	}
	switch strings.ToLower(strings.TrimSpace(transfer)) {
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, r)
	case "quoted-printable":
		r = quotedprintable.NewReader(r)
	}
	b, _ := io.ReadAll(io.LimitReader(r, 4<<20))
	text := decodeText(b, params["charset"])
	if media == "text/html" {
		l.html(text)
		return
	}
	l.plain.WriteString(text + "\n")
}

func (l *Letter) html(text string) {
	for _, m := range anchor.FindAllStringSubmatch(text, 300) {
		l.links = append(l.links, [2]string{html.UnescapeString(strings.Trim(m[1], `"' `)), strings.TrimSpace(html.UnescapeString(anyTag.ReplaceAllString(m[2], "")))})
	}
	if formTag.MatchString(text) {
		l.add("high", "信件裡有輸入欄位", "正當的公司不會請你直接在信件裡填資料")
	}
	l.plain.WriteString(html.UnescapeString(anyTag.ReplaceAllString(text, " ")) + "\n")
}

func domainOf(address string) string {
	_, d, _ := strings.Cut(address, "@")
	return strings.ToLower(strings.Trim(d, "> "))
}

func brandOf(name string) *brand {
	n := strings.ToLower(name)
	for i, b := range brandList {
		if strings.Contains(n, "蝦皮") && b.name == "蝦皮" {
			return &brandList[i]
		}
		for _, x := range strings.FieldsFunc(n, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
			if b.keys[x] {
				return &brandList[i]
			}
		}
	}
	return nil
}

func judgeLetter(raw []byte) *Letter {
	l := &Letter{List: []Finding{}, Hosts: []string{}}
	raw = bytes.TrimLeft(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), "\r\n\t ")
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err == nil && (m.Header.Get("From") != "" || m.Header.Get("Received") != "") {
		l.Mail = true
		l.headers(m.Header)
		l.part(m.Header.Get("Content-Type"), m.Header.Get("Content-Transfer-Encoding"), m.Header.Get("Content-Disposition"), m.Body, 0)
	} else {
		l.plain.WriteString(decodeText(raw, ""))
	}
	text := l.plain.String()
	if len(text) > 1<<20 {
		text = strings.ToValidUTF8(text[:1<<20], "")
	}
	for _, x := range bareLink.FindAllStringIndex(text, 300) {
		if x[0] > 0 && text[x[0]-1] == '@' {
			continue
		}
		l.links = append(l.links, [2]string{text[x[0]:x[1]], ""})
	}
	l.judgeLinks()
	for _, name := range l.files {
		clean := strings.ToLower(strings.TrimRight(name, ". "))
		e := ext(clean)
		inner := ext(strings.TrimSuffix(clean, "."+e))
		switch {
		case runExt[e] && baitExt[inner]:
			l.add("high", "附件偽裝成文件", name+" 其實是程式")
		case runExt[e] || e == "one" || e == "apk":
			l.add("high", "附件是程式", name+" 打開就會執行")
		case e == "docm" || e == "xlsm" || e == "pptm":
			l.add("high", "附件含有巨集", name+" 開啟後可能執行指令")
		case e == "html" || e == "htm" || e == "svg":
			l.add("high", "附件是網頁", name+" 常用來假冒登入頁面，避開網址檢查")
		case e == "zip" || e == "rar" || e == "7z":
			l.add("warn", "附件是壓縮檔", name+" 解壓縮後先掃描再打開")
		}
	}
	for i, p := range phrases {
		whole := l.Subject + "\n" + text
		for _, x := range p.re.FindAllStringIndex(whole, 20) {
			hit := whole[x[0]:x[1]]
			if i == 0 && warning.MatchString(strings.ToValidUTF8(whole[max(0, x[0]-24):x[1]], "")) {
				continue
			}
			l.add("warn", p.name, "「"+strings.Join(strings.Fields(hit), " ")+"」。"+p.why)
			break
		}
	}
	return l
}

func (l *Letter) headers(h mail.Header) {
	l.Subject = headerText(h.Get("Subject"))
	from := headerText(h.Get("From"))
	l.From = from
	shown, address := from, from
	parser := mail.AddressParser{WordDecoder: &words}
	if a, err := parser.Parse(h.Get("From")); err == nil {
		shown, address = a.Name, a.Address
	} else if i := strings.LastIndex(from, "<"); i >= 0 {
		shown, address = from[:i], strings.Trim(from[i:], "<> ")
	} else {
		shown = ""
	}
	d := domainOf(address)
	if d != "" {
		if _, why := judgeLink("https://" + d); why != "" {
			l.add("high", "寄件網域可疑", why)
		} else if b := brandOf(shown); b != nil && !b.good.MatchString(rootName(d)) {
			l.add("high", "寄件人名稱和地址不符", "名稱寫 "+shown+"，實際是從 "+d+" 寄出")
		}
	}
	if strings.Contains(shown, "@") {
		if x := domainOf(shown); x != "" && rootName(x) != rootName(d) {
			l.add("high", "寄件人名稱藏了另一個地址", "名稱顯示 "+shown+"，實際是 "+address)
		}
	}
	if a, err := parser.Parse(h.Get("Reply-To")); err == nil && d != "" {
		if r := domainOf(a.Address); r != "" && rootName(r) != rootName(d) {
			l.add("warn", "回信會寄到別的地方", "寄件網域是 "+d+"，回信卻會寄到 "+a.Address)
		}
	}
	if auth := strings.ToLower(h.Get("Authentication-Results")); auth != "" {
		failed := []string{}
		for _, k := range []string{"spf", "dkim", "dmarc"} {
			if strings.Contains(auth, k+"=fail") || strings.Contains(auth, k+"=softfail") || strings.Contains(auth, k+"=permerror") {
				failed = append(failed, strings.ToUpper(k))
			}
		}
		if len(failed) > 0 {
			level := "warn"
			if strings.Contains(auth, "dmarc=fail") {
				level = "high"
			}
			l.add(level, "寄件人驗證失敗", strings.Join(failed, "、")+" 沒有通過，寄件地址可能是假冒的")
		}
	}
}

func (l *Letter) judgeLinks() {
	seen := map[string]bool{}
	for _, x := range l.links {
		raw := x[0]
		low := strings.ToLower(raw)
		if strings.HasPrefix(low, "mailto:") || strings.HasPrefix(low, "tel:") || strings.HasPrefix(raw, "#") {
			continue
		}
		if strings.HasPrefix(low, "javascript:") || strings.HasPrefix(low, "data:") {
			l.add("high", "連結會執行指令", "這不是一般網站的連結")
			continue
		}
		if !strings.Contains(low, "://") {
			raw = "https://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if m := domainIn.FindStringSubmatch(x[1]); m != nil && rootName(strings.ToLower(m[1])) != rootName(h) {
			l.add("high", "連結文字和實際網站不同", "看起來是 "+strings.ToLower(m[1])+"，實際會打開 "+h)
		}
		if seen[h] {
			continue
		}
		seen[h] = true
		if _, why := judgeLink(raw); why != "" {
			l.add("high", "連結可疑", why)
		} else if shortUrl.MatchString(h) {
			l.add("warn", "使用縮網址", h+" 看不到真正的目的地")
		}
		if e := ext(u.Path); runExt[e] && e != "com" || e == "apk" || e == "mobileconfig" {
			l.add("warn", "連結會下載程式", h+" 會下載 ."+e+" 檔")
		}
		if !numeric.MatchString(h) && strings.Contains(h, ".") && len(l.Hosts) < 12 {
			l.Hosts = append(l.Hosts, h)
		}
	}
}

func (l *Letter) lookup() {
	type answer struct{ host, state string }
	c := make(chan answer, len(l.Hosts))
	for _, h := range l.Hosts {
		go func() { c <- answer{h, lookupHost(h)} }()
	}
	missed := 0
	for range l.Hosts {
		switch a := <-c; a.state {
		case "blocked":
			l.add("high", "連結在惡意網站名單上", a.host)
		case "missing":
			l.add("warn", "連結的網域不存在", a.host+" 可能已經被撤銷")
		case "error":
			missed++
		}
	}
	if missed > 0 {
		l.add("warn", "名單查詢不完整", strconv.Itoa(missed)+" 個網站查不到結果，請檢查網路")
	}
}
