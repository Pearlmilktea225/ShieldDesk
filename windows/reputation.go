package main

import (
	"crypto/sha1"
	"encoding/hex"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

var reputationZone = ".hash.cymru.com"

func dnsText(name string) string {
	var r *syscall.DNSRecord
	if syscall.DnsQuery(name, syscall.DNS_TYPE_TEXT, 0, nil, &r, nil) != nil || r == nil {
		return ""
	}
	defer syscall.DnsRecordListFree(r, 1)
	for x := r; x != nil; x = x.Next {
		if x.Type != syscall.DNS_TYPE_TEXT {
			continue
		}
		d := (*syscall.DNSTXTData)(unsafe.Pointer(&x.Data[0]))
		out := ""
		for _, s := range unsafe.Slice(&d.StringArray[0], int(min(d.StringCount, 16))) {
			out += syscall.UTF16ToString(unsafe.Slice(s, strlen(s)+1))
		}
		return out
	}
	return ""
}

func reputation(hash string) (int, bool) {
	ip, ok := dnsAddress(hash + reputationZone)
	if !ok || ip != "127.0.0.2" {
		return 0, false
	}
	f := strings.Fields(strings.Trim(dnsText(hash+reputationZone), `"`))
	if len(f) > 1 {
		if n, err := strconv.Atoi(strings.TrimSuffix(f[len(f)-1], "%")); err == nil {
			return n, true
		}
	}
	return -1, true
}

func sha1File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha1.New()
	_, err = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), err
}

func (g *Guard) cloudCheck(path string, v *Verdict) {
	g.store.mu.Lock()
	off := g.store.NoCloud
	g.store.mu.Unlock()
	if off {
		return
	}
	h, err := sha1File(path)
	if err != nil {
		return
	}
	n, bad := reputation(h)
	if !bad {
		return
	}
	switch {
	case n >= 30:
		v.Level = "high"
		v.Reasons = append(v.Reasons, "雲端資料庫有 "+strconv.Itoa(n)+"% 的防毒軟體判定為惡意檔案")
	case n >= 0:
		if v.Level == "ok" {
			v.Level = "warn"
		}
		v.Reasons = append(v.Reasons, "雲端資料庫有 "+strconv.Itoa(n)+"% 的防毒軟體判定為惡意檔案，可能是誤判")
	default:
		if v.Level == "ok" {
			v.Level = "warn"
		}
		v.Reasons = append(v.Reasons, "雲端資料庫有這個檔案的惡意紀錄")
	}
}
