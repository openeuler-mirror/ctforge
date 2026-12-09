import axios from 'axios';

import { clearAuth, getToken } from '@/utils/auth';

const BASE = '/api';

export const http = axios.create({
  baseURL: BASE,
  timeout: 650000,
});

// 请求带 token
http.interceptors.request.use((cfg) => {
  const token = getToken();
  if (token) cfg.headers.Authorization = `Bearer ${token}`;
  return cfg;
});

// 统一解包 {code,data,message}
http.interceptors.response.use(
  (res) => {
    const d = res.data;
    if (d && typeof d.code === 'number') {
      if (d.code === 0) return d.data;
      return Promise.reject(new Error(d.message || `错误码 ${d.code}`));
    }
    return d;
  },
  (err) => {
    const status = err.response?.status;
    if (status === 401) {
      clearAuth();
      if (!location.pathname.startsWith('/login')) location.href = '/login';
    }
    const msg = err.response?.data?.message || err.message || '请求失败';
    return Promise.reject(new Error(msg));
  },
);

// ---------- 认证 ----------
export interface LoginResult {
  token: string;
  username: string;
  role: 'admin' | 'operator' | 'viewer';
  expires_at: number;
}

export interface CaptchaResult {
  captcha_id: string;
  image: string; // PNG data URI，可直接放 <img src>
}

export const getCaptcha = () => http.get<never, CaptchaResult>('/auth/captcha');

export const login = (username: string, password: string, captchaId: string, captchaCode: string) =>
  http.post<never, LoginResult>('/auth/login', {
    username,
    password,
    captcha_id: captchaId,
    captcha_code: captchaCode,
  });
export const logout = () => http.post('/auth/logout');
export const getMe = () => http.get<never, { username: string; role: string }>('/auth/me');
export const changePassword = (old_password: string, new_password: string) =>
  http.post('/auth/password', { old_password, new_password });

// ---------- 账户 ----------
export interface Account {
  username: string;
  role: 'admin' | 'operator' | 'viewer';
  display_name?: string;
  disabled?: boolean;
  must_change?: boolean;
  created_at: string;
  last_login?: string;
}

export const listAccounts = () => http.get<never, Account[]>('/accounts');
export const createAccount = (data: { username: string; password: string; role: string; display_name?: string }) =>
  http.post('/accounts', data);
export const updateAccount = (name: string, data: { role?: string; disabled?: boolean; password?: string }) =>
  http.put(`/accounts/${name}`, data);
export const deleteAccount = (name: string) => http.delete(`/accounts/${name}`);
export const listAudit = (limit = 200) => http.get<never, any[]>(`/audit?limit=${limit}`);

// ---------- 登录审计 ----------
// 管理员返回全局记录；普通用户服务端强制只返回本人记录
export interface LoginAuditEntry {
  time: string;
  user: string;
  event: 'login' | 'logout' | string;
  ok: boolean;
  reason?: string;
  ip: string;
  ua?: string;
}
export const listLoginAudit = (limit = 300) => http.get<never, LoginAuditEntry[]>(`/audit/logins?limit=${limit}`);

// ---------- 主机 ----------
export interface Agent {
  agent_id: string;
  machineid?: string; // 主机唯一标识（机器级：OS machine-id 或首启生成，重装 agent/改名不变）
  name: string;
  hostname: string;
  ip: string;
  source_ip?: string; // 连接来源地址（server 视角）：与自报 ip 不同时说明中间有 NAT/docker 网关改写
  remark?: string; // 用户自定义备注名
  os: string;
  arch: string;
  version: string;
  online: boolean;
  discovered?: boolean;
  last_seen: string;
  online_at?: number;
  offline_at?: number;
  latency_ms?: number;
  latency_history?: number[];
  approval?: string;
  os_version?: string;
  kernel?: string;
  disk_total_kb?: number;
  disk_used_kb?: number;
  disk_percent?: number;
  offline_count?: number;
  alerts?: any[];
  net_rx_rate?: number;
  net_tx_rate?: number;
  /** 速率历史（服务端环形 120 点，fast 1s 节奏 ≈ 2 分钟窗口）：总览趋势条数据源 */
  net_rx_history?: number[];
  net_tx_history?: number[];
  /** TCP 连接数（fast 指标喂活：无 TCP 块报文时保留上一读数） */
  net_conns?: number;
  ctforge_state?: string; // running/started/failed/not_installed
  ctforge_message?: string; // ctforged 状态描述
  ctforge_at?: number; // 上报时间戳
  asset?: {
    owner: string;
    org_id?: string; // 归属部门（组织架构 OrgUnit.ID）
    env?: string;
    department?: string;
    location?: string;
    project?: string; // 所属项目
    arch_tier?: string; // 业务架构层级（区别于 agent 上报的 CPU arch）
    description?: string;
    updated_at?: number;
    updated_by?: string;
  };
  last_heartbeat?: {
    timestamp: number;
    uptime_sec: number;
    load1: number;
    mem_percent: number;
    disk_percent: number;
  };
  last_metrics?: {
    timestamp: number;
    uptime_sec: number;
    cpu_percent: number;
    cpu_steal_percent?: number; // 虚机被宿主偷走的时间占比
    load1: number;
    load5: number;
    load15: number;
    mem_total_kb: number;
    mem_used_kb: number;
    mem_percent: number;
    mem_available_kb?: number; // 可用内存（权威值）
    mem_cached_kb?: number;
    mem_buffers_kb?: number;
    swap_total_kb?: number;
    swap_used_kb?: number;
    swap_percent?: number; // swap 使用率（内存压力领先指标）
    disk_total_kb: number;
    disk_used_kb: number;
    disk_percent: number;
    procs: number;
    /** TCP 连接状态分布（fast 级喂活；无则为空） */
    tcp?: TCPStates;
    /** hwmon 温度传感器读数（temp 级；虚机通常无传感器则空） */
    temps?: TempItem[];
  };
}

/** TCP 连接状态分布（fast 指标携带；net_conns 取 total） */
export interface TCPStates {
  total: number;
  established: number;
  time_wait: number;
  close_wait: number;
  listen: number;
  syn_recv: number;
  syn_sent: number;
}

/** hwmon 温度传感器读数 */
export interface TempItem {
  name: string;
  label?: string;
  temp_index: number;
  celsius: number;
}

export interface MetricPoint {
  timestamp: number;
  cpu: number;
  mem: number;
  disk: number;
  load1: number;
}

export interface LogEntry {
  timestamp: number;
  level: string;
  message: string;
}

export const listAgents = () => http.get<never, Agent[]>('/agents');

// ---------- 主机检索 ----------
// 万台级清单检索：服务端按关键字（主机名/备注/名称/IP/ID/OS）过滤并截断，仅返回摘要。
// 选主机场景（扫描/加固）一律走此接口，避免全量拉取 /api/agents。
export interface AgentBrief {
  agent_id: string;
  name: string;
  hostname: string;
  remark?: string;
  ip: string;
  os?: string;
  os_version?: string;
  online: boolean;
}
export const searchAgents = (keyword = '', limit = 20, onlineOnly = true) =>
  http.get<never, AgentBrief[]>(
    `/agents/search?keyword=${encodeURIComponent(keyword)}&limit=${limit}&online=${onlineOnly ? 1 : 0}`,
  );
export const getAgent = (id: string) => http.get<never, Agent>(`/agents/${id}`);
export const getMetrics = (id: string) => http.get<never, MetricPoint[]>(`/agents/${id}/metrics`);

/** 时序库序列点（t=毫秒） */
export interface TSDbPoint {
  t: number;
  v: number;
}

/** 时序库单序列（name=label 展示名，标量家族为空） */
export interface TSDbSeries {
  name: string;
  points: TSDbPoint[];
}

/** /agents/{id}/tsdb 响应：按指标家族分组的序列集 */
export interface TSDbData {
  range: string;
  step_sec: number;
  series: Record<string, TSDbSeries[]>;
}

/** 主机详情监控面板数据源：VictoriaMetrics 时序。
 * range 走预设（10m~30d）；custom 传 epoch 秒事件区间（服务端按跨度归档步长） */
export const getTSDb = (id: string, range: string, custom?: { start: number; end: number }) =>
  http.get<never, TSDbData>(
    custom
      ? `/agents/${id}/tsdb?start=${custom.start}&end=${custom.end}`
      : `/agents/${id}/tsdb?range=${encodeURIComponent(range)}`,
  );
export const getLogs = (id: string, limit = 200) => http.get<never, LogEntry[]>(`/agents/${id}/logs?limit=${limit}`);
export const analyzeLogs = (id: string, keyword = '', level = '', limit = 200) =>
  http.get<never, { entries: LogEntry[]; stats: Record<string, number> }>(
    `/agents/${id}/logs-analyze?keyword=${encodeURIComponent(keyword)}&level=${level}&limit=${limit}`,
  );

// ---------- 配置 / 文件 ----------
export const getConfig = (id: string) => http.get<never, Record<string, string>>(`/agents/${id}/config`);
export const setConfig = (id: string, key: string, value: string) => http.put(`/agents/${id}/config`, { key, value });

export interface FileEntry {
  name: string;
  path: string;
  is_dir: boolean;
  size: number;
  mode: string;
  mod_time: number;
}

export const listFiles = (id: string, path: string) =>
  http.get<never, { path: string; files: FileEntry[] }>(`/agents/${id}/files`, { params: { path } });
export const readFile = (id: string, path: string) =>
  http.get<never, { path: string; size: number; content_base64: string; truncated: boolean }>(`/agents/${id}/files`, {
    params: { path, download: 1 },
  });
export const writeFile = (id: string, path: string, contentBase64: string, append = false) =>
  http.put(`/agents/${id}/files`, { path, content_base64: contentBase64, append });
export const fileAction = (
  id: string,
  action: 'mkdir' | 'delete' | 'rename',
  path: string,
  from?: string,
  to?: string,
) => http.post(`/agents/${id}/files`, { action, path, from, to });

// ---------- 系统服务 ----------
export interface ServiceEntry {
  name: string;
  load: string;
  active: string;
  sub: string;
  description: string;
  enabled: string;
}

export const listServices = (id: string, filter = '') =>
  http.get<never, ServiceEntry[]>(`/agents/${id}/services?filter=${encodeURIComponent(filter)}`);
export const serviceAction = (id: string, name: string, action: string) =>
  http.post(`/agents/${id}/services`, { name, action });

// ---------- 软件包 ----------
export interface PkgEntry {
  name: string;
  arch: string;
  version: string;
  update: string;
  repo: string;
}

export const listPkgUpdates = (id: string) =>
  http.get<never, { manager: string; count: number; updates: PkgEntry[] }>(`/agents/${id}/packages/updates`);
export const upgradePkg = (id: string, packages: string[] = []) =>
  http.post<never, { ok: boolean; output: string; message: string }>(`/agents/${id}/packages/upgrade`, { packages });
export const pkgHistory = (id: string) => http.get<never, any[]>(`/agents/${id}/packages/history`);

// ---------- 安全审计 ----------
export interface SecCheck {
  item: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
  suggest?: string;
}
export interface PortInfo {
  proto: string;
  port: number;
  process: string;
  address: string;
}
export interface SecurityAudit {
  firewall: { active: boolean; backend: string };
  ports: PortInfo[];
  ssh: {
    port: number;
    permit_root_login: boolean;
    password_auth: boolean;
    pubkey_auth: boolean;
    max_auth_tries: number;
  };
  checks: SecCheck[];
}

export const securityAudit = (id: string) => http.get<never, SecurityAudit>(`/agents/${id}/security`);

// ---------- 系统账户（被管理主机上的 Linux 用户） ----------
export interface SysUser {
  username: string;
  uid: number;
  gid: number;
  home: string;
  shell: string;
  locked: boolean;
  last_login?: string;
}

export const listSysUsers = (id: string) => http.get<never, SysUser[]>(`/agents/${id}/sys-users`);
export const changeSysUserPassword = (id: string, username: string, new_password: string) =>
  http.post(`/agents/${id}/sys-users/passwd`, { username, new_password });
export const lockSysUser = (id: string, username: string, lock: boolean) =>
  http.post(`/agents/${id}/sys-users/lock`, { username, lock });

// ---------- 系统日志 ----------
export interface SysLogEntry {
  timestamp: number;
  priority: string;
  unit?: string;
  message: string;
}

export interface SysLogQuery {
  source?: string;
  priority?: string;
  unit?: string;
  keyword?: string;
  lines?: number;
}

export const querySysLog = (id: string, q: SysLogQuery = {}) => {
  const p = new URLSearchParams();
  Object.entries(q).forEach(([k, v]) => {
    if (v !== undefined && v !== '') p.append(k, String(v));
  });
  return http.get<never, { entries: SysLogEntry[]; total: number }>(`/agents/${id}/sys-log?${p.toString()}`);
};

// ---------- 登录 / 重启日志 ----------
export interface LoginLogEntry {
  time: number;
  user?: string;
  terminal?: string;
  host?: string;
  status: string; // success / failed
}

export interface RebootBoot {
  boot_time: number;
  shutdown_time?: number;
  duration_sec?: number;
  state: string; // running / clean / crash
  kernel?: string;
}

export interface RebootCurrent {
  boot_time: number;
  uptime_sec: number;
}

export const getLoginLog = (id: string) =>
  http.get<never, { entries: LoginLogEntry[]; total: number }>(`/agents/${id}/login-log`);

export const getRebootLog = (id: string) =>
  http.get<never, { boots: RebootBoot[]; current?: RebootCurrent | null; total: number }>(`/agents/${id}/reboot-log`);

// ---------- 认证 / 内核 / 定时任务 / 软件包日志 ----------
export interface AuthLogEntry {
  time: number;
  kind: string; // sudo / su / ssh_ok / ssh_fail / ssh_invalid / session_open / session_close
  user?: string;
  host?: string;
  detail?: string;
}

export interface KernelLogEntry {
  time: number;
  level: number;
  level_name: string; // emerg..debug
  message: string;
}

export interface CronLogEntry {
  time: number;
  user?: string;
  command?: string;
}

export interface PkgLogEntry {
  time: number;
  action: string; // install / upgrade / remove / purge
  package: string;
  version?: string;
  old_version?: string;
}

export const getAuthLog = (id: string) =>
  http.get<never, { entries: AuthLogEntry[]; total: number }>(`/agents/${id}/auth-log`);

export const getKernelLog = (id: string) =>
  http.get<never, { entries: KernelLogEntry[]; total: number }>(`/agents/${id}/kernel-log`);

export const getCronLog = (id: string) =>
  http.get<never, { entries: CronLogEntry[]; total: number }>(`/agents/${id}/cron-log`);

export const getPkgLog = (id: string) =>
  http.get<never, { entries: PkgLogEntry[]; total: number }>(`/agents/${id}/pkg-log`);

// ---------- 宕机分析 ----------
export interface CrashFrame {
  func: string;
  raw: string;
  module?: string;
}

export type CrashEventKind =
  | 'oom'
  | 'soft_lockup'
  | 'hard_lockup'
  | 'hung_task'
  | 'rcu_stall'
  | 'fs_error'
  | 'io_error'
  | 'hw_error'
  | 'segfault';

export interface CrashEvent {
  kind: CrashEventKind | string;
  line: string;
}

export interface CrashLogEntry {
  source: 'vmcore' | 'journal_prev' | 'journal_current' | string;
  crash_time: number; // epoch 秒，0=不可得
  panic?: string;
  frames: CrashFrame[] | null; // null=agent 未升级
  events: CrashEvent[] | null;
  tainted?: string;
  raw_tail: string;
  path?: string;
}

export interface CrashLogResult {
  entries: CrashLogEntry[];
  total: number;
  kernel?: string;
  collected_at: number; // epoch 毫秒
  stale?: boolean; // 离线回看的缓存
}

export const getCrashLog = (id: string, refresh = false) =>
  http.get<never, CrashLogResult>(`/agents/${id}/crash-log${refresh ? '?refresh=1' : ''}`);

export interface CrashMatchHit {
  pattern_id: string;
  name: string;
  severity: 'info' | 'warning' | 'critical' | string;
  advice?: string;
  confidence: number; // 0~1
  reason: string;
  keywords_hit?: string[];
  funcs_hit?: string[];
}

export interface CrashEntryReport {
  source: string;
  crash_time: number;
  panic?: string;
  frame_count: number;
  entry?: CrashLogEntry;
  hits: CrashMatchHit[];
}

export interface CrashMatchReport {
  agent_id: string;
  kernel?: string;
  collected_at: number;
  stale?: boolean;
  reports: CrashEntryReport[];
  matched: number;
}

export const matchCrashLog = (id: string) =>
  http.post<never, CrashMatchReport>(`/agents/${id}/crash-log/match`);

export interface CrashAIResult {
  analysis: AIAnalysis;
  match: CrashMatchReport;
}

export const analyzeCrash = (id: string, timeoutMs = 300000) =>
  http.post<never, CrashAIResult>(`/agents/${id}/crash-analyze`, undefined, { timeout: timeoutMs });

// ---------- 宕机知识库 ----------
export interface CrashPattern {
  id: string;
  name: string;
  enabled: boolean;
  severity: 'info' | 'warning' | 'critical' | string;
  keywords?: string[];
  funcs?: string[];
  advice?: string;
  builtin?: boolean; // 内置条目：可停用，不可删除/改写
}

export type CrashPatternInput = Partial<Omit<CrashPattern, 'id' | 'builtin' | 'enabled'>>;

export const getCrashPatterns = () => http.get<never, CrashPattern[]>('/crash/patterns');

export const createCrashPattern = (p: CrashPatternInput) =>
  http.post<never, CrashPattern>('/crash/patterns', p);

export const updateCrashPattern = (id: string, p: CrashPatternInput) =>
  http.put<never, { id: string }>(`/crash/patterns/${id}`, p);

export const deleteCrashPattern = (id: string) =>
  http.delete<never, { id: string }>(`/crash/patterns/${id}`);

export const toggleCrashPattern = (id: string, enabled: boolean) =>
  http.post<never, { id: string; enabled: boolean }>(`/crash/patterns/${id}/${enabled ? 'enable' : 'disable'}`);

export const resetCrashPatterns = () => http.post<never, CrashPattern[]>('/crash/patterns/reset');

// ---------- 网络监控 ----------
export interface NetIface {
  name: string;
  rx_bytes: number;
  rx_packets: number;
  rx_errs: number;
  tx_bytes: number;
  tx_packets: number;
  tx_errs: number;
  up: boolean;
}

export const getNetTraffic = (id: string) =>
  http.get<never, { timestamp: number; interfaces: NetIface[]; rx_rate: number; tx_rate: number }>(
    `/agents/${id}/net/traffic`,
  );

export interface NetConn {
  timestamp: number;
  tcp_states: Record<string, number>;
  udp_count: number;
  total_tcp: number;
  top_remotes: { address: string; count: number }[];
  top_processes: { name: string; pid: number; count: number }[];
}

export const getNetConn = (id: string) => http.get<never, NetConn>(`/agents/${id}/net/conn`);

// ---------- 远程命令 ----------
export interface CmdResult {
  ok: boolean;
  exit_code: number;
  stdout: string;
  stderr: string;
  duration_ms: number;
}

export const execCommand = (id: string, command: string, timeout_sec = 60) =>
  http.post<never, CmdResult>(`/agents/${id}/exec`, { command, timeout_sec });

// ---------- 批准管理 ----------
export interface PendingAgent {
  agent_id: string;
  hostname: string;
  ip: string;
  os?: string;
  os_version?: string;
  kernel?: string;
  arch?: string;
  version?: string;
  disk_total_kb?: number;
  disk_used_kb?: number;
  disk_percent?: number;
  approval?: string;
  last_seen?: string;
}

export const listApprovals = () =>
  http.get<
    never,
    { pending: PendingAgent[]; approved: number; rejected: PendingAgent[]; server_id: string; auto_approve?: boolean }
  >('/approvals');
export const approveAgent = (id: string) => http.post(`/approvals/${id}/approve`);
export const rejectAgent = (id: string) => http.post(`/approvals/${id}/reject`);

// ---------- 全局设置（批准策略） ----------
export interface GlobalSettings {
  auto_approve: boolean;
}
export const getSettings = () => http.get<never, GlobalSettings>('/settings');
export const setAutoApprove = (v: boolean) => http.put<never, GlobalSettings>('/settings', { auto_approve: v });

// ---------- 部署 ----------
export const getDeployInfo = () =>
  http.get<
    never,
    {
      script: string;
      command: string;
      server_host: string;
      server_port: number;
      server_id: string;
      fingerprint: string;
    }
  >('/deploy/script');

// ---------- 定时任务 ----------
export interface CronTask {
  id: string;
  name: string;
  enabled: boolean;
  cron: string;
  command: string;
  timeout_sec: number;
  agents: string[];
  created_at?: number;
  last_run_at?: number;
  last_status?: string;
  next_run_at?: number;
  run_count?: number;
}

export const listTasks = () => http.get<never, CronTask[]>('/tasks');
export const createTask = (t: Partial<CronTask>) => http.post('/tasks', t);
export const updateTask = (id: string, t: Partial<CronTask>) => http.put(`/tasks/${id}`, t);
export const deleteTask = (id: string) => http.delete(`/tasks/${id}`);
export const runTaskNow = (id: string) => http.post(`/tasks/${id}/run`);
export const listTaskRecords = (limit = 100) => http.get<never, any[]>(`/tasks/records?limit=${limit}`);

// ---------- 告警 ----------
export interface AlertItem {
  id: string;
  agent_id: string;
  kind: string;
  level: string;
  title: string;
  detail: string;
  created_at: number;
  resolved: boolean;
  resolved_at?: number;
}

export const listAlerts = (includeResolved = false) =>
  http.get<never, AlertItem[]>(`/alerts?resolved=${includeResolved ? 1 : 0}`);

/* ---- 主机级告警规则（主机详情「告警」功能） ---- */
export interface AlertRule {
  traffic_enabled: boolean;
  traffic_rx_bps: number;
  traffic_tx_bps: number;
  traffic_sec: number;
  ssh_enabled: boolean;
  ssh_fail_limit: number;
  ssh_window_sec: number;
  ssh_notify_login: boolean;
}

/** 服务端引擎的 SSH 状态快照（规则窗口内失败累计 + 最近来源/登录） */
export interface SSHAlertStatus {
  window_sec: number;
  window_fails: number;
  last_ips?: string;
  last_fail_at?: number;
  last_login_at?: number;
  last_login?: string;
}

export const getAlertRules = (id: string) =>
  http.get<never, { rule: AlertRule; ssh_status?: SSHAlertStatus }>(`/agents/${id}/alert-rules`);

export const setAlertRules = (id: string, rule: AlertRule) =>
  http.put<never, { ok: boolean; rule: AlertRule }>(`/agents/${id}/alert-rules`, rule);

/** 本主机告警条目（新在前，含已解决） */
export const listAgentAlerts = (id: string) => http.get<never, AlertItem[]>(`/agents/${id}/alerts`);

/** 告警解决：缺省 kind 级（状态型告警）；带 alertId 逐条确认（事件型） */
export const resolveAlert = (agentId: string, kind: string, alertId?: string) =>
  http.post<never, { ok: boolean }>(`/alerts/${agentId}/${kind}/resolve`, alertId ? { id: alertId } : {});

// ---------- 通知配置 ----------
export interface NotifyChannel {
  id: string;
  name: string;
  type: 'email' | 'webhook';
  enabled: boolean;
  smtp_host?: string;
  smtp_port?: number;
  username?: string;
  password?: string;
  from?: string;
  to?: string[];
  use_tls?: boolean;
  url?: string;
  format?: string;
  headers?: Record<string, string>;
}

export interface NotifyRule {
  id: string;
  name: string;
  enabled: boolean;
  kinds: string[];
  min_level: string;
  channels: string[];
  time_windows?: string[];
  cooldown_sec: number;
}

export const getNotifyConfig = () =>
  http.get<never, { channels: NotifyChannel[]; rules: NotifyRule[] }>('/notify/config');
export const saveNotifyConfig = (cfg: any) => http.put('/notify/config', cfg);
export const upsertChannel = (ch: Partial<NotifyChannel>) =>
  ch.id ? http.put(`/notify/channels/${ch.id}`, ch) : http.post('/notify/channels/', ch);
export const deleteChannel = (id: string) => http.delete(`/notify/channels/${id}`);
export const testChannel = (id: string) => http.post('/notify/test', { channel_id: id });
export const upsertRule = (r: Partial<NotifyRule>) => saveNotifyConfigMergeRule(r);
export async function deleteRule(id: string) {
  const cfg = await getNotifyConfig();
  const rules = (cfg.rules || []).filter((r) => r.id !== id);
  await saveNotifyConfig({ channels: cfg.channels || [], rules });
  return { ok: true };
}

// 规则增删改通过整体配置保存实现（服务端 /notify/config 支持整体覆盖）
async function saveNotifyConfigMergeRule(patch: Partial<NotifyRule>) {
  const cfg = await getNotifyConfig();
  const rules = cfg.rules || [];
  if (patch.id) {
    const i = rules.findIndex((r) => r.id === patch.id);
    if (i >= 0) rules[i] = { ...rules[i], ...patch } as NotifyRule;
    else rules.push(patch as NotifyRule);
  } else {
    patch.id = `rule-${Date.now()}`;
    rules.push(patch as NotifyRule);
  }
  await saveNotifyConfig({ channels: cfg.channels || [], rules });
  return patch;
}

// ---------- 卸载审批 ----------
export interface UninstallReq {
  agent_id: string;
  hostname: string;
  reason?: string;
  at: number;
  approved: boolean;
  decided_at?: number;
}

export const listUninstallRequests = () => http.get<never, UninstallReq[]>('/uninstall-requests');
export const decideUninstall = (id: string, approved: boolean) => http.post(`/uninstall-requests/${id}`, { approved });

// ---------- 文件在线编辑 ----------
export const readFileText = (id: string, path: string) =>
  http.get<never, { path: string; size: number; content: string; binary: boolean; truncated: boolean }>(
    `/agents/${id}/files-edit`,
    { params: { path } },
  );
export const saveFileText = (id: string, path: string, content: string) =>
  http.put(`/agents/${id}/files-edit`, { path, content });

// ---------- 权限体系 ----------
export interface PermGroupDef {
  id: string;
  name: string;
  level: number;
  perms: string[];
}
export interface MachineScope {
  all: boolean;
  groups?: string[];
  agents?: string[];
}
export interface Grant {
  username: string;
  /** 授权对象类型：'' / 'user' = 用户（username=用户名）；'group' = 用户组（username=组 ID） */
  subject_type?: 'user' | 'group' | '';
  permissions: string[];
  scope: MachineScope;
  expires_at: number;
  created_at?: number;
  updated_at?: number;
  updated_by?: string;
}
export interface AgentGroup {
  id: string;
  name: string;
  description?: string;
  agents: string[];
  created_at?: number;
}
export interface UserGroup {
  id: string;
  name: string;
  description?: string;
  members: string[];
  created_at?: number;
}
export interface OrgUnit {
  id: string;
  name: string;
  parent_id?: string; // 上级部门（空=顶级）
  description?: string;
  members: string[]; // 成员账户
  created_at?: number;
}

export const getPermsMeta = () =>
  http.get<never, { groups: PermGroupDef[]; perms: string[]; levels: Record<string, number> }>('/perms/meta');
export const listGroups = () => http.get<never, AgentGroup[]>('/groups');
export const createGroup = (g: Partial<AgentGroup>) => http.post('/groups', g);
export const updateGroup = (id: string, g: Partial<AgentGroup>) => http.put(`/groups/${id}`, g);
export const deleteGroup = (id: string) => http.delete(`/groups/${id}`);
export const listGrants = () => http.get<never, Grant[]>('/grants');
export const getGrant = (u: string) => http.get<never, Grant>(`/grants/${u}`);
export const saveGrant = (u: string, g: Partial<Grant>) => http.put(`/grants/${u}`, g);
export const deleteGrant = (u: string) => http.delete(`/grants/${u}`);
// 用户组（RBAC）：一组用户共享授权（组授权）
export const listUserGroups = () => http.get<never, UserGroup[]>('/user-groups');
export const createUserGroup = (g: Partial<UserGroup>) => http.post('/user-groups', g);
export const updateUserGroup = (id: string, g: Partial<UserGroup>) => http.put(`/user-groups/${id}`, g);
export const deleteUserGroup = (id: string) => http.delete(`/user-groups/${id}`);
// 组授权（subject_type='group'）
export const listGroupGrants = () => http.get<never, Grant[]>('/group-grants');
export const getGroupGrant = (gid: string) => http.get<never, Grant>(`/group-grants/${gid}`);
export const saveGroupGrant = (gid: string, g: Partial<Grant>) => http.put(`/group-grants/${gid}`, g);
export const deleteGroupGrant = (gid: string) => http.delete(`/group-grants/${gid}`);
// 组织架构（部门树）：主机归属部门 → 部门成员（含下级部门）默认可见该主机
export const listOrgs = () => http.get<never, OrgUnit[]>('/orgs');
export const createOrg = (o: Partial<OrgUnit>) => http.post('/orgs', o);
export const updateOrg = (id: string, o: Partial<OrgUnit>) => http.put(`/orgs/${id}`, o);
export const deleteOrg = (id: string) => http.delete(`/orgs/${id}`);
export const getMyGrant = () =>
  http.get<
    never,
    { username: string; role: string; permissions: string[]; scope: MachineScope; expires_at: number; valid: boolean }
  >('/me/grant');

// ---------- 上下线历史 ----------
export interface HistEvent {
  agent_id: string;
  hostname: string;
  ip?: string;
  kind: 'online' | 'offline';
  at: number;
  duration_s?: number;
  latency_ms?: number;
}
export const listHistory = (agentId = '', limit = 200) =>
  http.get<never, HistEvent[]>(`/history?agent_id=${encodeURIComponent(agentId)}&limit=${limit}`);
export const historyStats = (agentId = '', hours = 24) =>
  http.get<never, Record<string, number>>(`/history/stats?agent_id=${encodeURIComponent(agentId)}&hours=${hours}`);

// ---------- 端口转发 ----------
export interface PortForward {
  id: string;
  agent_id: string;
  target_host: string;
  target_port: number;
  local_host: string;
  local_port: number;
  active: boolean;
  created_at: number;
  created_by?: string;
}
export const listPortForwards = () => http.get<never, PortForward[]>('/portforwards');
export const createPortForward = (f: Partial<PortForward>) => http.post('/portforwards', f);
export const deletePortForward = (id: string) => http.delete(`/portforwards/${id}`);

// ---------- AI ----------
export interface AIConfig {
  enabled: boolean;
  base_url: string;
  api_key: string;
  model: string;
  max_tokens: number;
}
export interface AIAnalysis {
  ok: boolean;
  summary: string;
  issues: { title: string; level: string; detail: string; metric: string }[];
  suggests: string[];
  analyzed_at: number;
}
export const getAIConfig = () => http.get<never, AIConfig>('/ai/config');
export const getAIStatus = () => http.get<never, { enabled: boolean; model?: string }>('/ai/status');
export const saveAIConfig = (c: Partial<AIConfig>) => http.put('/ai/config', c);
export const aiAnalyze = (id: string) => http.post<never, AIAnalysis>(`/agents/${id}/ai-analyze`);

// ---------- 安全中心（全局） ----------
export interface PostureHost {
  agent_id: string;
  hostname: string;
  online: boolean;
  ctforge_state?: string;
  audit_at?: number; // 毫秒；0=从未巡检
  pass: number;
  warn: number;
  fail: number;
  firewall_active: boolean;
  ssh_root_login: boolean;
  ssh_password_auth: boolean;
}
export interface PostureItem {
  item: string;
  pass: number;
  warn: number;
  fail: number;
  total: number;
}
export interface PostureSummary {
  hosts_total: number;
  hosts_online: number;
  hosts_audited: number;
  hosts_with_fail: number;
  checks_total: number;
  pass_rate: number;
  ctforge_running: number;
}
export interface PostureCheck {
  item: string;
  status: string; // pass / warn / fail
  detail: string;
  suggest?: string;
}
export interface SecurityPosture {
  hosts: PostureHost[];
  items: PostureItem[];
  items_raw: Record<string, PostureCheck[]>; // agent_id → 该机各检查项状态（基线矩阵）
  summary: PostureSummary;
}
export const getSecurityPosture = () => http.get<never, SecurityPosture>('/security/posture');

export interface BaselineRefreshResult {
  agent_id: string;
  hostname: string;
  ok: boolean;
  error?: string;
  pass: number;
  warn: number;
  fail: number;
}
export interface BaselineRefreshResp {
  results: BaselineRefreshResult[];
  total: number;
  ok: number;
  failed: number;
}
// 全量复检：对可见在线主机并发重跑 security_audit 刷新缓存（耗时取决于主机数）
export const refreshSecurityBaseline = (timeoutMs = 300000) =>
  http.post<never, BaselineRefreshResp>('/security/baseline/refresh', undefined, { timeout: timeoutMs });

// ---------- AI 安全 / AI 运营（全局） ----------
export const aiThreatAnalyze = (timeoutMs = 300000) =>
  http.post<never, AIAnalysis>('/ai/threat', undefined, { timeout: timeoutMs });
export const aiDutySummary = (timeoutMs = 300000) =>
  http.post<never, AIAnalysis>('/ai/duty', undefined, { timeout: timeoutMs });

// ---------- 硬件 / 磁盘 IO ----------
export interface Hardware {
  cpu_model: string;
  cpu_cores: number;
  cpu_threads: number;
  cpu_mhz?: number;
  mem_total_kb: number;
  swap_total_kb: number;
  disks: { name: string; model: string; size_gb: number; type: string; mount_on?: string; fs_type?: string }[];
  net_cards: { name: string; mac: string; speed: string; driver: string }[];
  /** null = agent 版本过旧未上报；数组（含空）= 已采集 */
  pci?: PCIDevice[] | null;
  usb?: USBDevice[] | null;
  virtualization?: string;
  bios_vendor?: string;
  board_name?: string;
  machine_id?: string;
}

/** 单个 PCI 功能：地址 domain:bus:dev.func；名称字段 agent 侧解析，缺失时为空 */
export interface PCIDevice {
  addr: string;
  vendor_id: string;
  device_id: string;
  vendor?: string;
  device?: string;
  class?: string;
  revision?: string;
  subsystem?: string;
  driver?: string;
}

/** 单个 USB 物理设备（根 hub 不含） */
export interface USBDevice {
  bus: number;
  dev: number;
  vendor_id: string;
  product_id: string;
  vendor?: string;
  product?: string;
  serial?: string;
  class?: string;
  speed?: string;
}
export const setAgentRemark = (id: string, remark: string) =>
  http.post<never, { ok: boolean; remark: string }>(`/agents/${id}/remark`, { remark });

export const getHardware = (id: string) => http.get<never, Hardware>(`/agents/${id}/hardware`);

export interface DiskIODev {
  name: string;
  read_kbps: number;
  write_kbps: number;
  read_iops: number;
  write_iops: number;
  util_pct: number;
}
export const getDiskIO = (id: string) =>
  http.get<never, { timestamp: number; devices: DiskIODev[] }>(`/agents/${id}/disk-io`);

// ---------- 磁盘 SMART ----------
export interface DiskSmartAttr {
  id: number;
  name: string;
  value: number;
  worst: number;
  thresh?: number;
  raw: number;
  raw_text?: string;
  warn?: boolean;
}
export interface DiskSmartNVMe {
  critical_warning: number;
  temperature_c: number;
  available_spare: number;
  spare_threshold: number;
  percentage_used: number;
  data_units_read: number;
  data_units_written: number;
  host_read_cmds: number;
  host_write_cmds: number;
  controller_busy_min: number;
  power_cycles: number;
  power_on_hours: number;
  unsafe_shutdowns: number;
  media_errors: number;
  err_log_entries: number;
  bytes_read?: number;
  bytes_written?: number;
}
export interface DiskSmartIdentify {
  model?: string;
  serial?: string;
  firmware?: string;
  rot_rate?: number;
  is_ssd?: boolean;
}
export interface DiskSmartDisk {
  name: string;
  device: string;
  model?: string;
  serial?: string;
  firmware?: string;
  size_bytes: number;
  rotational: number;
  transport: string;
  mount_on?: string;
  nvme?: DiskSmartNVMe;
  ata_identify?: DiskSmartIdentify;
  ata_attrs?: DiskSmartAttr[];
  ata_threshold?: string;
  health: string;
  reasons?: string[];
  error?: string;
}
export const getDiskSmart = (id: string) =>
  http.get<never, { disks: DiskSmartDisk[]; collected_at?: number }>(`/agents/${id}/disk-smart`);

// ---------- 统计 / 拓扑 ----------
export const getStatsOverview = () => http.get<never, Record<string, number>>('/stats/overview');
export const getStatsAgents = (hours = 24) => http.get<never, any[]>(`/stats/agents?hours=${hours}`);
export const getTopology = () => http.get<never, any>('/topology');

// ---------- 远程升级 / 卸载 ----------
// url 缺省：服务端按 agent 架构自动指向 /download/agent?arch=（已发布版本优先）
// 并自动补全 sha256 / version（发布版本或内置二进制的校验信息）
export const remoteUpgrade = (id: string, url?: string, version?: string, sha256?: string) =>
  http.post(`/agents/${id}/upgrade`, { url, version, sha256 });
export const remoteUninstall = (id: string) => http.post(`/agents/${id}/remote-uninstall`);

// ---------- 终端 ----------
export function terminalWSUrl(id: string) {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const token = getToken();
  return `${proto}://${location.host}/ws/terminal?agent_id=${encodeURIComponent(id)}&token=${encodeURIComponent(token)}`;
}
