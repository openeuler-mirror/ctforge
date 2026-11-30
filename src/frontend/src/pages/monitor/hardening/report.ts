// 扫描报告生成：把逐项扫描结果渲染成可下载的 markdown 报告。

import type { ScanItem, ScanResult, ScanStatus } from './scan';

export interface ScanOutcome {
  item: ScanItem;
  result: ScanResult;
}

const BADGE: Record<ScanStatus, string> = {
  pass: '✅ 通过',
  warn: '⚠️ 警告',
  fail: '❌ 风险',
  info: 'ℹ️ 信息',
};

const WEIGHT: Record<ScanStatus, number> = { fail: 0, warn: 1, info: 2, pass: 3 };

function now(): string {
  const d = new Date();
  const p = (n: number): string => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} `
    + `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function buildReport(
  hostLabel: string,
  agentId: string,
  outcomes: ScanOutcome[],
): string {
  const passN = outcomes.filter((o) => o.result.status === 'pass').length;
  const warnN = outcomes.filter((o) => o.result.status === 'warn').length;
  const failN = outcomes.filter((o) => o.result.status === 'fail').length;
  const infoN = outcomes.filter((o) => o.result.status === 'info').length;

  const lines: string[] = [
    '# CTForge 主机安全扫描报告',
    '',
    `- **主机**: ${hostLabel}（\`${agentId.slice(0, 12)}…\`）`,
    `- **扫描时间**: ${now()}`,
    `- **扫描项**: ${outcomes.length}　通过 ${passN}　警告 ${warnN}　风险 ${failN}　信息 ${infoN}`,
    '',
  ];

  const categories = [...new Set(outcomes.map((o) => o.item.category))];
  for (const cat of categories) {
    lines.push(`## ${cat}`, '', '| 状态 | 扫描项 | 结果 |', '| --- | --- | --- |');
    for (const o of outcomes.filter((x) => x.item.category === cat)) {
      lines.push(`| ${BADGE[o.result.status]} | ${o.item.name} | ${o.result.detail} |`);
    }
    lines.push('');
  }

  const risks = outcomes
    .filter((o) => o.result.status === 'fail' || o.result.status === 'warn')
    .sort((a, b) => WEIGHT[a.result.status] - WEIGHT[b.result.status]);
  lines.push('## 待处置清单', '');
  if (!risks.length) {
    lines.push('未发现风险或警告项。', '');
  } else {
    for (const o of risks) {
      lines.push(`- ${BADGE[o.result.status]} **${o.item.name}**：${o.result.detail}`);
    }
    lines.push('');
  }

  lines.push('---', '', `> 本报告由 CTForge 主机加固「实时扫描」自动生成；扫描为只读探测，未改动主机。风险项可在「基线加固」页一键处置。`);
  return lines.join('\n');
}

export function reportFileName(hostLabel: string): string {
  const d = new Date();
  const p = (n: number): string => String(n).padStart(2, '0');
  const host = (hostLabel || 'host').replace(/[^\w.-]+/g, '_');
  return `ctforge-scan-${host}-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}`
    + `-${p(d.getHours())}${p(d.getMinutes())}.md`;
}
