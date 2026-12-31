package main

import (
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "connect" {
		if c, err := net.Dial("tcp", os.Args[2]); err == nil {
			defer c.Close()
		}
		time.Sleep(60 * time.Second)
		return
	}
	if len(os.Args) != 3 || os.Args[1] != "write" || !strings.HasPrefix(filepath.Base(os.Args[2]), "shielddesk-test") {
		time.Sleep(60 * time.Second)
		return
	}
	list, _ := os.ReadDir(os.Args[2])
	for _, e := range list {
		b := make([]byte, 4000)
		rand.Read(b)
		os.WriteFile(filepath.Join(os.Args[2], e.Name()), b, 0o644)
		time.Sleep(150 * time.Millisecond)
	}
	time.Sleep(60 * time.Second)
}
