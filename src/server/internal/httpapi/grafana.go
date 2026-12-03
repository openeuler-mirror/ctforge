// Grafana 反向代理：把 /grafana/* 转发到 compose 内的 Grafana 容器。
//
// 会话桥：前端 SPA 的 Bearer token 存 localStorage，iframe 请求带不上
// Authorization 头。约定浏览器在加载 iframe 前写入 SameSite=Lax 的
// ctf_grafana cookie（httpOnly 不可行——cookie 由前端 JS 写），代理校验
// 该 cookie 与 Bearer 同源（auth.Verify），通过才转发。Grafana 侧另由
// 匿名 Viewer 角色兜底只读。写入侧见前端 GrafanaPanel 组件。
//
// 路径策略：不剥前缀。Grafana 配了 serve_from_sub_path，自认根为
// /grafana——标准子路径反代姿势，Grafana 生成的绝对链接（/grafana/api/…）
// 才会回到本代理而不会撞上 CTForge 自己的 /api。
package httpapi

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"ctforge/server/internal/auth"
)

// grafanaCookieName 前端写入的会话桥 cookie 名（path=/grafana）。
const grafanaCookieName = "ctf_grafana"

// NewGrafanaHandler 构造 /grafana 反代。upstream 为空 = 未部署 Grafana，
// 返回 nil（路由层跳过注册）。auth 为 nil（无鉴权模式）放行一切。
func NewGrafanaHandler(upstream string, auth *auth.Manager) http.Handler {
	if upstream == "" {
		return nil
	}
	target, err := url.Parse(upstream)
	if err != nil || target.Scheme == "" || target.Host == "" {
		return nil
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	// Grafana 慢查询（30d 大区间）给足超时；ws 升级由 ReverseProxy 自带支持
	rp.Transport = &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !grafanaAuthorized(r, auth) {
			http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
			return
		}
		// 反代改写 host 头让 Grafana 生成的链接域名正确
		r.Host = target.Host
		rp.ServeHTTP(w, r)
	})
}

// grafanaAuthorized 校验 ctf_grafana cookie（或同请求的 Bearer 头）。
func grafanaAuthorized(r *http.Request, auth *auth.Manager) bool {
	if auth == nil {
		return true // 无鉴权部署模式（auth 关闭）
	}
	token := grafanaTokenFrom(r)
	if token == "" {
		return false
	}
	_, ok := auth.Verify(token)
	return ok
}

func grafanaTokenFrom(r *http.Request) string {
	if c, err := r.Cookie(grafanaCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	// 同源顶层请求（如直接新标签页打开）也接受 Bearer 头
	h := r.Header.Get("Authorization")
	return strings.TrimPrefix(h, "Bearer ")
}
