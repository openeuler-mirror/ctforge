package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"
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
