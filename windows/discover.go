package main

import (
	"encoding/hex"
	"encoding/json"
	"net"
	"sort"
	"strings"
	"time"
)

const findPort = 47811

type Found struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	addr  string
	print []byte
}

type beacon struct {
	Nonce string `json:"nonce"`
	Name  string `json:"name"`
	Print string `json:"print"`
}

func announce(c net.PacketConn, name string, print []byte) {
	buf := make([]byte, 256)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if strings.Contains(err.Error(), "closed") {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		nonce, ok := strings.CutPrefix(string(buf[:n]), "SHIELDDESK1 ")
		if !ok || len(nonce) != 16 {
			continue
		}
		b, _ := json.Marshal(beacon{nonce, name, hex.EncodeToString(print)})
		c.WriteTo(b, from)
	}
}

func broadcasts() []net.IP {
	out := []net.IP{net.IPv4bcast}
	list, _ := net.InterfaceAddrs()
	for _, a := range list {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() == nil || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() || len(n.Mask) != 4 {
			continue
		}
		ip := n.IP.To4()
		b := make(net.IP, 4)
		for i := range b {
			b[i] = ip[i] | ^n.Mask[i]
		}
		out = append(out, b)
	}
	return out
}

func search(wait time.Duration) []Found {
	out := []Found{}
	c, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return out
	}
	defer c.Close()
	nonce := newID()
	ask := func() {
		for _, ip := range broadcasts() {
			c.WriteTo([]byte("SHIELDDESK1 "+nonce), &net.UDPAddr{IP: ip, Port: findPort})
		}
	}
	ask()
	again := time.AfterFunc(wait/2, ask)
	defer again.Stop()
	c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 1024)
	seen := map[string]bool{}
	for len(out) < 10 {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			break
		}
		var b beacon
		u, ok := from.(*net.UDPAddr)
		if !ok || json.Unmarshal(buf[:n], &b) != nil || b.Nonce != nonce {
			continue
		}
		p, err := hex.DecodeString(b.Print)
		name := cleanText(b.Name, 30)
		if err != nil || len(p) != 32 || name == "" || seen[b.Print] {
			continue
		}
		seen[b.Print] = true
		out = append(out, Found{b.Print[:16], name, net.JoinHostPort(u.IP.String(), classPort), p})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
