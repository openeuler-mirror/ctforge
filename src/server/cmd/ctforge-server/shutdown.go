package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"

	"ctforge/server/internal/history"
)

// shutdownDrainTimeout 关停排空预算：与 docker 默认 stop 宽限（10s）对齐。
const shutdownDrainTimeout = 10 * time.Second

// drainOnSignal 阻塞等待 sig，随后对 servers 依次优雅关停（跳过 nil）。
// Shutdown 停止接收新连接并等在途请求完成（预算内）；hijacked 连接
// （terminal WS）不归其管理，随进程退出。main 里 http.ErrServerClosed
// 分支自此有了真实触发者。
func drainOnSignal(sigCh <-chan os.Signal, servers ...*http.Server) {
	<-sigCh
	log.Printf("[ctforge-server] signal received, draining")
	ctx, cancel := context.WithTimeout(context.Background(), shutdownDrainTimeout)
	defer cancel()
	for _, srv := range servers {
		if srv == nil {
			continue
		}
		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("[ctforge-server] shutdown: %v", err)
		}
	}
}

// finishShutdown 排空收尾：drainOnSignal 在 goroutine 里依次 Shutdown
// 所有 server，drainDone 在全部排空后关闭。main 的 ListenAndServe 只盯
// HTTP server——不等这里就返回会拦腰杀仍在排空的 https 在途请求，也会
// 丢掉 history 在途异步落盘的最后一批记录。返回即保证：所有 server 已
// 排空、历史已 flush 到磁盘。
func finishShutdown(drainDone <-chan struct{}, hist *history.Manager) {
	<-drainDone
	if hist != nil {
		if err := hist.Flush(); err != nil {
			log.Printf("[ctforge-server] history flush: %v", err)
		}
	}
}
