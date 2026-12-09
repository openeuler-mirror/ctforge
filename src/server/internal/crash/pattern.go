// Package crash 实现宕机分析的知识库与堆栈匹配。
//
// 知识库由「崩溃模式」条目构成：每条模式带消息关键词与 Call Trace 函数
// 签名两组线索（至少一组）。匹配引擎对采集到的崩溃现场打分：
// 关键词命中在 panic/伴生事件/原文尾巴上做大小写折叠子串匹配；函数签名
// 与 Call Trace 帧做精确命中。两组线索都配置且都命中时视为强命中。
package crash

// Pattern 是一条宕机知识库模式。
type Pattern struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Severity string   `json:"severity"`            // info | warning | critical
	Keywords []string `json:"keywords,omitempty"`  // 消息线索：panic/事件/原文上的子串（任一命中）
	Funcs    []string `json:"funcs,omitempty"`     // 堆栈线索：Call Trace 函数名（任一命中）
	Advice   string   `json:"advice,omitempty"`    // 处置建议
	Builtin  bool     `json:"builtin,omitempty"`   // 内置条目（不可删除，可停用）
}

// patternIDSeed 为内置模式分配稳定 ID（自定义条目由 Manager 生成 ULID 风格 ID）。
var builtinPatterns = []Pattern{
	{
		ID: "kb-oom", Name: "内核内存耗尽（OOM kill）", Enabled: true, Severity: "critical", Builtin: true,
		Keywords: []string{"Out of memory", "oom-killer", "Killed process", "Memory cgroup out of memory"},
		Advice:   "确认内存/交换空间水位与 cgroup 限制，排查内存泄漏进程；必要时调整 limit 或扩容。",
	},
	{
		ID: "kb-soft-lockup", Name: "软锁死（soft lockup）", Enabled: true, Severity: "warning", Builtin: true,
		Keywords: []string{"soft lockup"},
		Funcs:    []string{"watchdog_timer_fn", "watchdog_hardlockup_warn"},
		Advice:   "排查长时间关中断/自旋的驱动或内核路径，检查 CPU 是否被单核打满、是否有 SMI/固件抢占。",
	},
	{
		ID: "kb-hard-lockup", Name: "硬锁死（hard lockup）", Enabled: true, Severity: "critical", Builtin: true,
		Keywords: []string{"hard lockup", "Watchdog detected hard"},
		Advice:   "硬锁死通常意味着 CPU 关中断死循环，重点排查驱动 BUG 与硬件（IOMMU/中断控制器）异常。",
	},
	{
		ID: "kb-hung-task", Name: "任务长时间阻塞（hung task）", Enabled: true, Severity: "warning", Builtin: true,
		Keywords: []string{"hung_task", "blocked for more than"},
		Funcs:    []string{"hung_task_handler", "watchdog"},
		Advice:   "定位 D 状态进程与它等待的 IO/锁，排查存储链路（磁盘/NFS/多路径）与文件系统 hang。",
	},
	{
		ID: "kb-rcu-stall", Name: "RCU 停滞（rcu stall）", Enabled: true, Severity: "warning", Builtin: true,
		Keywords: []string{"detected stall", "RCU stall"},
		Funcs:    []string{"rcu_check_callbacks", "rcu_sched_clock_irq", "rcu_note_context_switch"},
		Advice:   "RCU 停滞多因某 CPU 长时间不响应调度，排查中断风暴、SCHED_FIFO 独占线程与虚拟化 steal time。",
	},
	{
		ID: "kb-null-deref", Name: "空指针解引用", Enabled: true, Severity: "critical", Builtin: true,
		Keywords: []string{"NULL pointer dereference", "Unable to handle"},
		Advice:   "空指针崩溃多为驱动/模块 BUG，结合堆栈定位调用方；检查最近加载的内核模块与升级。",
	},
	{
		ID: "kb-gp-fault", Name: "通用保护错误（GPF）", Enabled: true, Severity: "critical", Builtin: true,
		Keywords: []string{"general protection fault"},
		Advice:   "保护错误常伴随堆栈损坏或非法内存访问，结合 Call Trace 判断是内核 BUG 还是模块越界。",
	},
	{
		ID: "kb-kernel-panic", Name: "内核 panic（通用）", Enabled: true, Severity: "critical", Builtin: true,
		Keywords: []string{"Kernel panic"},
		Advice:   "结合 panic 原因行与堆栈判断根因；开启 kdump 收集 vmcore 以便离线分析。",
	},
}
