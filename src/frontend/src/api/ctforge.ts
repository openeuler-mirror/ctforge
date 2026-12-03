// 复用 agent.ts 的 http 实例（统一 baseURL、鉴权与错误处理）
export { http } from './agent';
import { http } from './agent';

// ---------- CTForge eBPF 管理 ----------

// 控制面只读调用的前端超时：略高于服务端同级超时（10s），
// 让服务端的分级超时先返回带原因的错误，而不是浏览器干等断链。
// 写操作（insmod/rmmod/mod/deploy）沿用全局默认超时。
const CT_TIMEOUT = 15_000;

export interface CtforgeModule {
  name?: string;
  [key: string]: unknown;
}

export interface CtforgeStatus {
  [key: string]: unknown;
}

export const ctforgeLsmod = (agentId: string) =>
  http.post<never, CtforgeModule[]>(`/agents/${agentId}/ctforge/lsmod`, undefined, { timeout: CT_TIMEOUT });

export const ctforgeStatus = (agentId: string) =>
  http.post<never, CtforgeStatus>(`/agents/${agentId}/ctforge/status`, undefined, { timeout: CT_TIMEOUT });

// insmod 参数（可选）：kmod module-params / elf 子进程 argv，
// 空格分隔 key=value（服务端封顶 256）
export const ctforgeInsmod = (agentId: string, module: string, params?: string) =>
  http.post<never, Record<string, unknown>>(
    `/agents/${agentId}/ctforge/insmod`,
    params ? { module, params } : { module },
    { timeout: CT_TIMEOUT * 2 },
  );

export const ctforgeRmmod = (agentId: string, module: string) =>
  http.post<never, Record<string, unknown>>(`/agents/${agentId}/ctforge/rmmod`, { module }, { timeout: CT_TIMEOUT * 2 });

export const ctforgeModCmd = (agentId: string, module: string, subcmd: string) =>
  http.post<never, Record<string, unknown>>(`/agents/${agentId}/ctforge/mod`, { module, subcmd }, { timeout: CT_TIMEOUT * 2 });

// payload_dir 全量模块目录（name/loaded/path）
export const ctforgeShow = (agentId: string) =>
  http.post<never, CtforgeModule[]>(`/agents/${agentId}/ctforge/show`, undefined, { timeout: CT_TIMEOUT });

// 事件收集器状态
export const ctforgeEvents = (agentId: string) =>
  http.post<never, CtforgeStatus>(`/agents/${agentId}/ctforge/events`, undefined, { timeout: CT_TIMEOUT });

// 限时规则：params = "list" / "apply SECS 'cmd' -- 'revert'" / "cancel ID"
export const ctforgeTtl = (agentId: string, params: string) =>
  http.post<never, Record<string, unknown>>(`/agents/${agentId}/ctforge/ttl`, { params }, { timeout: CT_TIMEOUT });

// ctforged 日志（服务日志 + 内核侧日志尾部）
export const ctforgeLogs = (agentId: string, lines = 200) =>
  http.post<never, { ok: boolean; exit_code: number; stdout: string; stderr: string }>(
    `/agents/${agentId}/ctforge/logs`,
    { lines },
    { timeout: CT_TIMEOUT * 3 }
  );

// 事件收集器结构化事件（当日 JSONL 尾部，服务端解析；module 可选过滤）
export interface CtforgeEventEv {
  ver?: number;
  type?: number;
  action?: string; // deny | allow | unknown
  pid?: number;
  uid?: number;
  ts_ns?: number;
  dev?: number;
  ino?: number;
  value?: number;
  ctx?: string;
}
export interface CtforgeEventRecord {
  ts: string;
  module: string;
  ev?: CtforgeEventEv;
  elf?: Record<string, unknown>; // elf 子进程事件（kind/remote/line 等）
  msg?: string; // legacy 记录
}
export interface CtforgeEventlogRes {
  ok: boolean;
  count: number;
  module?: string;
  events: CtforgeEventRecord[];
  skipped?: number;
  truncated?: boolean;
}
export const ctforgeEventlog = (agentId: string, lines = 200, module = '') =>
  http.post<never, CtforgeEventlogRes>(`/agents/${agentId}/ctforge/eventlog`, { lines, module }, { timeout: CT_TIMEOUT * 2 });

// ---- 模块可视化配置元数据（meta 协议 v1，模块 .so 导出 ctforge_<name>_meta，
// ---- 经既有 mod 通道透传：subcmd='meta' → {code:0, meta:{...}}） ----
export interface MetaEnumOpt {
  v: string; // 提交值
  l: string; // 显示标签
}
export interface MetaVar {
  k: string; // tokens 中 $k 引用
  label: string;
  type: 'string' | 'path' | 'int' | 'enum';
  req?: boolean;
  ph?: string; // 占位提示
  enum?: MetaEnumOpt[];
}
export interface MetaForm {
  title: string;
  tokens: string[]; // 字面量或 $var
  vars: MetaVar[];
}
export interface MetaPolicy {
  list: string; // dump 返回中的策略数组字段
  row?: Record<string, string>; // dump 行字段 → 表单变量名
  fix?: Record<string, string>; // 删除时固定注入的变量值
  form?: number; // 删除使用的表单索引（默认 0）
}
export interface MetaCmd {
  name: string;
  desc?: string;
  forms?: MetaForm[]; // 有 forms → 可视化表单
  policy?: MetaPolicy; // 有 policy → 策略列表（行级删除）
  report?: boolean; // true → 结果可直接展示（dump/apply 类）
}
export interface ModuleMeta {
  ver?: number;
  desc?: string;
  cmds: MetaCmd[];
}

// 部署 ctforged 到目标主机（通过 agent 下发命令执行安装脚本）
export const ctforgeDeploy = (agentId: string) =>
  http.post<never, { ok: boolean; exit_code: number; stdout: string; stderr: string }>(
    `/agents/${agentId}/ctforge/deploy`
  );
