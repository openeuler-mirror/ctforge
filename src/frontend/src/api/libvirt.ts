import { http } from './agent';

// 虚拟机管理（libvirt）：服务端 libvirt.go 配套。
// 读接口走 agent.view；生命周期动作需 agent.libvirt 权限（服务端校验）。
export interface LibvirtDomain {
  name: string;
  id: string;    // 运行中为域编号，关机为 '-'
  state: string; // running / shut off / paused / ...
}

export interface LibvirtListResult {
  ok: boolean;
  libvirt: boolean; // libvirtd 是否可用
  domains: LibvirtDomain[];
  error?: string;
}

export interface LibvirtDisk {
  type: string;
  device: string;
  target: string;
  source: string; // 卷路径，可含空格
}

export interface LibvirtIface {
  type: string;
  source: string;
  model: string;
  mac: string;
}

export interface LibvirtInfoResult {
  ok: boolean;
  domain: string;
  id: string;
  state: string;
  uuid: string;
  os: string;
  cpus: number;
  max_memory_kib: number;
  used_memory_kib: number;
  autostart: boolean;
  persistent: boolean;
  disks: LibvirtDisk[];
  ifaces: LibvirtIface[];
  error?: string;
}

export interface LibvirtActionResult {
  ok: boolean;
  domain: string;
  action: string;
  error?: string;
}

export const listLibvirtDomains = (agentId: string) =>
  http.get<never, LibvirtListResult>(`/agents/${agentId}/libvirt/list`);

export const getLibvirtInfo = (agentId: string, domain: string) =>
  http.get<never, LibvirtInfoResult>(
    `/agents/${agentId}/libvirt/info?domain=${encodeURIComponent(domain)}`,
  );

/** 生命周期动作白名单：与服务端/agent 白名单一致 */
export const libvirtAction = (agentId: string, domain: string, action: LibvirtAction) =>
  http.post<never, LibvirtActionResult>(`/agents/${agentId}/libvirt/action`, {
    domain,
    action,
  });

export type LibvirtAction =
  | 'start'
  | 'shutdown'
  | 'destroy'
  | 'reboot'
  | 'reset'
  | 'suspend'
  | 'resume';
