// Package webui 把公开登录资源与必须登录后才能获取的工作区分开嵌入。
package webui

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
)

//go:embed assets/* private/*
var files embed.FS

type workspace struct {
	HTML    string   `json:"html"`
	CSS     string   `json:"css"`
	Modules []string `json:"modules"`
}

type UI struct {
	content []byte
	scripts string
	styles  string
}

func readAsset(path string) string {
	data, err := files.ReadFile(path)
	if err != nil {
		panic(err)
	} // 嵌入文件缺失属于构建错误，不能退回整个文件系统。
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

func sourceHash(source string) string {
	digest := sha256.Sum256([]byte(source))
	return "'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) + "'"
}

// Handler 从相同的规范化字节生成 CSP 和私有内容，保持严格脚本策略。
func Handler() *UI {
	data := workspace{HTML: readAsset("private/workspace.html"), CSS: readAsset("private/workspace.css")}
	var hashes []string
	for _, name := range []string{"navigation", "settings", "routes", "vpn", "subscription", "traffic", "access"} {
		source := readAsset("private/" + name + ".js")
		data.Modules = append(data.Modules, source)
		hashes = append(hashes, sourceHash(source))
	}
	content, err := json.Marshal(data)
	if err != nil {
		panic(err)
	}
	return &UI{content: content, scripts: strings.Join(hashes, " "), styles: sourceHash(data.CSS)}
}

// Workspace 仅由 API 的入口绑定鉴权中间件调用。
func (ui *UI) Workspace(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Write(ui.content)
}

// ServeHTTP 逐项匹配公开文件，禁止目录遍历、目录索引及未列出的管理模块。
func (ui *UI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var file, kind string
	switch r.URL.Path {
	case "/", "/index.html":
		file, kind = "index.html", "text/html"
		policy := w.Header().Get("Content-Security-Policy")
		policy = strings.Replace(policy, "script-src 'self'", "script-src 'self' "+ui.scripts, 1)
		policy = strings.Replace(policy, "style-src 'self'", "style-src 'self' "+ui.styles, 1)
		w.Header().Set("Content-Security-Policy", policy)
	case "/main.js", "/auth.js":
		file, kind = r.URL.Path[1:], "text/javascript"
	case "/style.css":
		file, kind = "style.css", "text/css"
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", kind+"; charset=utf-8")
	if r.Method != http.MethodHead {
		w.Write([]byte(readAsset("assets/" + file)))
	}
}
