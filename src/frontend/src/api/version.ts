// 版本信息与 agent 版本发布管理（服务端 versions.go 配套）
//   GET  /api/versions         内置组件版本 + 当前发布（页面版本对比基准）
//   GET  /api/agent-releases   已发布版本列表 / 内置信息
//   POST /api/agent-releases   发布新版本（multipart：version/notes/file_amd64/file_arm64）
//   POST /api/agent-releases/{version}/activate | /delete
import { http } from './agent';

export interface ReleaseFile {
  name: string;
  sha256: string;
  size: number;
}

export interface AgentRelease {
  version: string;
  notes?: string;
  published_at: number;
  published_by?: string;
  files: Record<string, ReleaseFile>; // amd64 / arm64
}

export interface VersionsInfo {
  ctforged: string; // 内置合体二进制 daemon 版本（v0.1.1-20261127）
  agent: string; // 内置 agent 版本（0.2.1）
  agent_release: AgentRelease | null; // 当前生效发布（null = 未发布用内置）
}

export interface ReleasesInfo {
  versions: AgentRelease[];
  latest: string; // 生效版本；空 = 内置
  builtin: { version: string; files: Record<string, ReleaseFile> };
}

export const getVersions = () => http.get<never, VersionsInfo>('/versions');

export const listReleases = () => http.get<never, ReleasesInfo>('/agent-releases');

export const publishRelease = (version: string, notes: string, files: { amd64?: File; arm64?: File }) => {
  const fd = new FormData();
  fd.append('version', version);
  fd.append('notes', notes);
  if (files.amd64) fd.append('file_amd64', files.amd64);
  if (files.arm64) fd.append('file_arm64', files.arm64);
  // 二进制上传走长超时（默认 650s 足够，显式声明便于将来收敛）
  return http.post<never, AgentRelease>('/agent-releases', fd, { timeout: 300_000 });
};

export const activateRelease = (version: string) =>
  http.post<never, { latest: string }>(`/agent-releases/${encodeURIComponent(version)}/activate`, undefined);

export const deleteRelease = (version: string) =>
  http.post<never, { deleted: string }>(`/agent-releases/${encodeURIComponent(version)}/delete`, undefined);

// ---------- 版本号比较（semver 风格） ----------
// 规则：去 v 前缀 → 按 . 分段取前三段数值比较 → 相等视为不旧
// 后缀（-20261127 等）不参与比较：v0.1.0 == v0.1.0-20261127
export function parseVersion(v: string): number[] {
  const s = v.trim().replace(/^v/i, '').split('-')[0];
  const parts = s.split('.');
  const nums: number[] = [];
  for (let i = 0; i < 3; i++) nums.push(Number(parts[i]) || 0);
  return nums;
}

// a < b → -1；a > b → 1；相等（含后缀差异）→ 0
export function compareVersion(a: string, b: string): number {
  if (!a || !b) return 0;
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}
