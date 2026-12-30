package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	key := flag.String("key", "", "")
	exe := flag.String("exe", "", "")
	version := flag.String("version", "", "")
	android := flag.String("android", "", "")
	out := flag.String("out", "update.json", "")
	create := flag.Bool("new", false, "")
	flag.Parse()
	if *create {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		fail(err)
		f, err := os.OpenFile(*key, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		fail(err)
		_, err = f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n")
		fail(err)
		fail(f.Close())
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
		return
	}
	k, err := os.ReadFile(*key)
	fail(err)
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(k)))
	fail(err)
	if len(seed) != ed25519.SeedSize || *version == "" {
		fail(fmt.Errorf("需要有效的金鑰和版本"))
	}
	b, err := os.ReadFile(*exe)
	fail(err)
	sum := sha256.Sum256(b)
	hash := hex.EncodeToString(sum[:])
	text := fmt.Sprintf("ShieldDesk-update\n%s\n%d\n%s", *version, len(b), hash)
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte(text))
	j, _ := json.MarshalIndent(map[string]any{"version": *version, "size": len(b), "sha256": hash, "signature": base64.StdEncoding.EncodeToString(sig), "android": *android}, "", "  ")
	fail(os.WriteFile(*out, append(j, '\n'), 0o644))
}
