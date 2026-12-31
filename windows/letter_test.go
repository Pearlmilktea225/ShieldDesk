package main

import (
	"encoding/base64"
	"testing"
)

func names(l *Letter) map[string]bool {
	m := map[string]bool{}
	for _, f := range l.List {
		m[f.Name] = true
	}
	return m
}

func TestLetter(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte(`<p>您的帳號異常，請於24小時內驗證</p><a href="https://apple.com.id-verify.example/login">https://apple.com/verify</a>`))
	bad := "Authentication-Results: mx.google.com; spf=fail; dmarc=fail\r\nFrom: \"Apple 支援\" <no-reply@secure-mail.example>\r\nReply-To: x@other.example\r\nSubject: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("最後通知")) + "?=\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + body + "\r\n--b\r\nContent-Type: application/octet-stream; name=\"invoice.pdf.exe\"\r\nContent-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n\r\nMZ\r\n--b--\r\n"
	l := judgeLetter([]byte(bad))
	got := names(l)
	for _, n := range []string{"寄件人名稱和地址不符", "回信會寄到別的地方", "寄件人驗證失敗", "連結文字和實際網站不同", "連結可疑", "附件偽裝成文件", "帳號或付款異常", "製造時間壓力"} {
		if !got[n] {
			t.Errorf("missing %s in %+v", n, l.List)
		}
	}
	if !l.Mail || l.Subject != "最後通知" || len(l.Hosts) != 2 {
		t.Errorf("%+v", l)
	}
	fine := "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\nFrom: GitHub <noreply@github.com>\r\nSubject: Your weekly digest\r\nContent-Type: text/html\r\n\r\n<a href=\"https://github.com/a\">View on GitHub</a> <a href=\"https://github.com/b\">github.com/b</a>"
	if l := judgeLetter([]byte(fine)); len(l.List) != 0 {
		t.Errorf("false alarm %+v", l.List)
	}
	for text, want := range map[string]string{
		"【郵局】您的包裹無法配送，請點 https://bit.ly/abc 補填地址": "使用縮網址",
		"媽我手機壞了，等下收到驗證碼傳給我":                       "要求提供驗證碼或密碼",
		"老師帶你操作，保證獲利，加LINE ID：abc":                "中獎、投資或高薪",
		"請到 paypa1-login.com 驗證":                  "連結可疑",
	} {
		if l := judgeLetter([]byte(text)); !names(l)[want] {
			t.Errorf("%s: %+v", text, l.List)
		}
	}
	for _, text := range []string{"明天八點校門口集合，記得帶水壺", "作業放在 https://classroom.google.com/c/abc 記得交", "媽，我今天會晚點回家", "你的驗證碼是 123456，請勿告訴他人", "驗證碼請勿告訴他人", "請勿將驗證碼告訴任何人"} {
		if l := judgeLetter([]byte(text)); len(l.List) != 0 {
			t.Errorf("false alarm %s: %+v", text, l.List)
		}
	}
	if s := decodeText([]byte{0xa4, 0xa4, 0xa4, 0xe5}, "big5"); s != "中文" {
		t.Error(s)
	}
}

func TestHosts(t *testing.T) {
	text := "# note\r\n127.0.0.1 localhost\r\n::1 localhost\r\n0.0.0.0 ads.example.com\r\n1.2.3.4 www.facebook.com # x\r\n127.0.0.1 update.microsoft.com\r\n10.0.0.5 nas.home\r\n192.168.1.2 host.docker.internal\r\n"
	got := map[string]string{}
	for _, x := range readHosts(text) {
		got[x.ID] = x.Level
	}
	if len(got) != 4 || got["hosts:www.facebook.com"] != "high" || got["hosts:update.microsoft.com"] != "high" || got["hosts:nas.home"] != "warn" || got["blocklist"] != "ok" {
		t.Error(got)
	}
}
