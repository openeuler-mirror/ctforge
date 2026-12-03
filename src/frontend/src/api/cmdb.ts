// CMDB 资产管理（服务端 cmdb.go 配套）
// 责任人语义：未维护的记录 owner=admin（主机默认属于管理员），管理员可分配给其他账户
import { http } from './agent';

export interface CmdbRow {
  agent_id: string;
  machineid?: string;
  name: string;
  hostname: string;
  remark?: string;
  ip: string;
  os: string;
  os_version?: string;
  arch: string;
  online: boolean;
  discovered?: boolean;
  owner: string;
  org_id?: string;
  env?: string;
  department?: string;
  location?: string;
  project?: string;
  arch_tier?: string;
  description?: string;
  updated_at?: number;
  updated_by?: string;
}

export interface AssetUpdate {
  owner?: string;
  org_id?: string;
  env?: string;
  department?: string;
  location?: string;
  project?: string;
  arch_tier?: string;
  description?: string;
}

export const listCMDB = () => http.get<never, CmdbRow[]>('/cmdb');

export const updateCMDB = (agentId: string, a: AssetUpdate) =>
  http.put<never, AssetUpdate & { updated_at?: number; updated_by?: string }>(`/cmdb/${encodeURIComponent(agentId)}`, a);
