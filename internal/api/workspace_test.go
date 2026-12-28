package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dream-until-dawn/trojan_proxy/internal/webui"
)

// 以匿名浏览器、过期会话和管理会话分别检查同一入口。
func TestPrivateWorkspaceBoundary(t *testing.T) {
	const origin = "https://console.example.org"
	handler := (&Server{Auth: &testAuthentication{}, Static: webui.Handler(), Origins: map[string]bool{origin: true}}).Handler()
	call := func(method, path, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, origin+path, nil)
		r.Header.Set("Origin", origin)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("响应允许缓存", path)
		}
		return w
	}
	page := call("GET", "/", "")
	for _, path := range []string{"/", "/index.html", "/main.js", "/auth.js", "/style.css"} {
		w := call("GET", path, "")
		if w.Code != 200 {
			t.Fatal("登录依赖不可用", path)
		}
		for _, keyword := range []string{"Trojan", "Clash", "VPN", "订阅", "/api/routes", "/api/traffic", "/api/access", "/api/settings", "/api/certificates", "vpn.js", "subscription.js"} {
			if strings.Contains(strings.ToLower(w.Body.String()), strings.ToLower(keyword)) {
				t.Fatal("登录资源包含管理信息", path, keyword)
			}
		}
	}
	missing := call("GET", "/unlisted", "")
	for _, path := range []string{"/vpn.js", "/settings.js", "/subscription.js", "/traffic.js", "/routes.js", "/navigation.js", "/access.js", "/workspace.css", "/private/workspace.html", "/private/vpn.js", "/assets/", "/subscription/clash", "/subscription/clash?token=bad"} {
		w := call("GET", path, "")
		if w.Code != 404 || w.Body.String() != missing.Body.String() || w.Header().Get("Content-Type") != missing.Header().Get("Content-Type") {
			t.Fatal("未授权响应泄露资源类型", path, w.Code)
		}
	}
	for _, token := range []string{"", "expired"} {
		w := call("POST", "/api/workspace", token)
		if w.Code != 401 || w.Body.String() != call("POST", "/api/unknown", token).Body.String() || strings.Contains(w.Body.String(), "dashboard") {
			t.Fatal("未授权获取工作区", w.Code)
		}
	}
	w := call("POST", "/api/workspace", "fixture-session")
	var payload struct {
		HTML, CSS string
		Modules   []string
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &payload) != nil || !strings.Contains(payload.HTML, "vpn-status") || len(payload.Modules) != 7 || payload.CSS == "" {
		t.Fatal("已认证工作区不完整")
	}
	csp := page.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "unsafe-") || strings.Contains(csp, "blob:") {
		t.Fatal("内容安全策略被放宽")
	}
	for _, source := range append(payload.Modules, payload.CSS) {
		hash := sha256.Sum256([]byte(source))
		if !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(hash[:])+"'") {
			t.Fatal("浏览器将拒绝加载管理资源")
		}
	}
}
