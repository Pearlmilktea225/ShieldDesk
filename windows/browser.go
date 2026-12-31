package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Extension struct {
	Browser string   `json:"browser"`
	Profile string   `json:"profile"`
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Powers  []string `json:"powers"`
	Store   bool     `json:"store"`
	Level   string   `json:"level"`
}

var browserHomes = [][2]string{{"Chrome", `Google\Chrome\User Data`}, {"Edge", `Microsoft\Edge\User Data`}, {"Brave", `BraveSoftware\Brave-Browser\User Data`}}

var extensionPowers = [][2]string{
	{"debugger", "可以完全控制分頁"}, {"nativeMessaging", "可以和電腦上的程式溝通"}, {"proxy", "可以更改網路代理"}, {"cookies", "可以讀取登入狀態"},
	{"webRequestBlocking", "可以攔截和修改網路要求"}, {"management", "可以管理其他擴充功能"}, {"clipboardRead", "可以讀取剪貼簿"}, {"history", "可以讀取瀏覽紀錄"}, {"desktopCapture", "可以擷取螢幕"},
}

func readManifest(dir string) (Extension, bool) {
	var x Extension
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return x, false
	}
	var m struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		Update   string `json:"update_url"`
		Locale   string `json:"default_locale"`
		Need     []any  `json:"permissions"`
		Hosts    []any  `json:"host_permissions"`
		Contents []struct {
			Matches []string `json:"matches"`
		} `json:"content_scripts"`
	}
	if json.Unmarshal([]byte(strings.TrimPrefix(string(b), "\ufeff")), &m) != nil {
		return x, false
	}
	x.Name, x.Version = m.Name, m.Version
	if k, ok := strings.CutPrefix(m.Name, "__MSG_"); ok {
		k = strings.TrimSuffix(k, "__")
		for _, l := range []string{"zh_TW", m.Locale, "en"} {
			t, err := os.ReadFile(filepath.Join(dir, "_locales", l, "messages.json"))
			var all map[string]struct{ Message string }
			if err != nil || l == "" || json.Unmarshal([]byte(strings.TrimPrefix(string(t), "\ufeff")), &all) != nil {
				continue
			}
			found := ""
			for n, v := range all {
				if strings.EqualFold(n, k) {
					found = v.Message
				}
			}
			if found != "" {
				x.Name = found
				break
			}
		}
	}
	x.Name = cleanText(x.Name, 60)
	have, wide := map[string]bool{}, false
	broad := func(s string) bool {
		return s == "<all_urls>" || strings.HasPrefix(s, "*://*/") || strings.HasPrefix(s, "http://*/") || strings.HasPrefix(s, "https://*/")
	}
	for _, p := range append(m.Need, m.Hosts...) {
		if s, ok := p.(string); ok {
			have[s] = true
			wide = wide || broad(s)
		}
	}
	for _, c := range m.Contents {
		for _, s := range c.Matches {
			wide = wide || broad(s)
		}
	}
	x.Powers = []string{}
	if wide {
		x.Powers = append(x.Powers, "可以讀取和更改所有網站的內容")
	}
	strong := false
	for i, p := range extensionPowers {
		if have[p[0]] {
			x.Powers = append(x.Powers, p[1])
			strong = strong || i < 5
		}
	}
	u := strings.ToLower(m.Update)
	x.Store = strings.HasPrefix(u, "https://clients2.google.com/") || strings.HasPrefix(u, "https://edge.microsoft.com/")
	x.Level = "ok"
	if wide && strong || !x.Store {
		x.Level = "warn"
	}
	if !x.Store && wide {
		x.Level = "high"
	}
	return x, true
}

func extensions() []Extension {
	out := []Extension{}
	for _, b := range browserHomes {
		root := filepath.Join(os.Getenv("LOCALAPPDATA"), b[1])
		profiles, _ := os.ReadDir(root)
		for _, p := range profiles {
			if p.Name() != "Default" && !strings.HasPrefix(p.Name(), "Profile ") {
				continue
			}
			base := filepath.Join(root, p.Name(), "Extensions")
			ids, _ := os.ReadDir(base)
			for _, id := range ids {
				if len(id.Name()) != 32 {
					continue
				}
				versions, _ := os.ReadDir(filepath.Join(base, id.Name()))
				for i := len(versions) - 1; i >= 0; i-- {
					if x, ok := readManifest(filepath.Join(base, id.Name(), versions[i].Name())); ok {
						x.Browser, x.Profile, x.ID = b[0], p.Name(), id.Name()
						out = append(out, x)
						break
					}
				}
			}
		}
	}
	order := map[string]int{"high": 0, "warn": 1, "ok": 2}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Level != out[j].Level {
			return order[out[i].Level] < order[out[j].Level]
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func (g *Guard) checkExtensions() {
	now := map[string]bool{}
	list := extensions()
	for _, x := range list {
		now[x.Browser+"/"+x.ID] = true
	}
	s := g.store
	s.mu.Lock()
	old := s.Extensions
	s.Extensions, s.dirty = now, true
	s.mu.Unlock()
	if old == nil {
		return
	}
	for _, x := range list {
		if old[x.Browser+"/"+x.ID] || x.Level == "ok" {
			continue
		}
		why := strings.Join(x.Powers, "、")
		if !x.Store {
			why = "不是從官方商店安裝。" + why
		}
		s.log(x.Level, x.Browser+" 新增了擴充功能「"+x.Name+"」", why, "")
	}
}
