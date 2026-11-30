// 实时安全扫描：只读探测项清单（不改主机）。
// 每项 = { cmd 只读命令, evaluate 前端评估 }，扫描器逐项执行后评估，
// 结果交 report.ts 生成可下载的 markdown 报告。

export type ScanStatus = 'pass' | 'warn' | 'fail' | 'info';

export interface ScanResult {
  status: ScanStatus;
  detail: string;
}

export interface ScanItem {
  id: string;
  category: string;
  name: string;
  cmd: string;
  evaluate: (stdout: string, rc: number) => ScanResult;
}

const pass = (detail: string): ScanResult => ({ status: 'pass', detail });
const warn = (detail: string): ScanResult => ({ status: 'warn', detail });
const fail = (detail: string): ScanResult => ({ status: 'fail', detail });
const info = (detail: string): ScanResult => ({ status: 'info', detail });

const firstLine = (s: string): string => s.trim().split('\n')[0] || '';

export const SCAN_ITEMS: ScanItem[] = [
  // ==================== 系统信息 ====================
  {
    id: 'os', category: '系统信息', name: '操作系统',
    cmd: 'head -2 /etc/os-release',
    evaluate: (o) => info(o.replace(/\n/g, ' ').trim() || '未知'),
  },
  {
    id: 'kernel', category: '系统信息', name: '内核版本',
    cmd: 'uname -r',
    evaluate: (o) => info(o.trim() || '未知'),
  },
  {
    id: 'hostname', category: '系统信息', name: '主机名',
    cmd: 'hostname',
    evaluate: (o) => info(o.trim() || '未知'),
  },
  {
    id: 'uptime', category: '系统信息', name: '运行时长',
    cmd: "uptime -p 2>/dev/null || awk '{printf \"+%d 天\", $1/86400}' /proc/uptime",
    evaluate: (o) => info(o.trim() || '未知'),
  },

  // ==================== 账户与认证 ====================
  {
    id: 'uid0', category: '账户与认证', name: 'UID=0 特权账户',
    cmd: 'awk -F: \'($3=="0"&&$1!="root"){print $1}\' /etc/passwd',
    evaluate: (o) => (o.trim()
      ? fail(`存在非 root 特权账户: ${o.trim().replace(/\n/g, ', ')}`)
      : pass('仅 root')),
  },
  {
    id: 'emptypw', category: '账户与认证', name: '空密码账户',
    cmd: 'awk -F: \'($2==""){print $1}\' /etc/shadow',
    evaluate: (o) => (o.trim()
      ? fail(`空密码账户: ${o.trim().replace(/\n/g, ', ')}`)
      : pass('无空密码账户')),
  },
  {
    id: 'md5hash', category: '账户与认证', name: '弱哈希密码',
    cmd: 'awk -F: \'($2~/^\\$1\\$/){print $1}\' /etc/shadow',
    evaluate: (o) => (o.trim()
      ? fail(`MD5 弱哈希账户: ${o.trim().replace(/\n/g, ', ')}`)
      : pass('无弱哈希密码')),
  },
  {
    id: 'loginusers', category: '账户与认证', name: '可登录账户',
    cmd: 'awk -F: \'$7!~/(nologin|false)$/{print $1}\' /etc/passwd | grep -c .',
    evaluate: (o) => info(`${firstLine(o)} 个可登录账户`),
  },
  {
    id: 'rootkeys', category: '账户与认证', name: 'root 授权公钥',
    cmd: "wc -l < /root/.ssh/authorized_keys 2>/dev/null || echo none",
    evaluate: (o) => {
      const n = parseInt(firstLine(o), 10);
      if (Number.isNaN(n)) return pass('无 authorized_keys');
      return n > 0 ? warn(`root 有 ${n} 个授权公钥（人工确认）`) : pass('无授权公钥');
    },
  },

  // ==================== SSH 服务 ====================
  {
    id: 'sshroot', category: 'SSH 服务', name: 'root 登录策略',
    cmd: 'sshd -T 2>/dev/null | awk \'$1=="permitrootlogin"{print $2}\'',
    evaluate: (o) => {
      const v = firstLine(o);
      if (v === 'yes') return fail('允许 root 密码直接登录');
      if (v === 'prohibit-password') return pass('仅禁用 root 密码登录');
      return pass(v ? `策略: ${v}` : '未知');
    },
  },
  {
    id: 'sshdemptypw', category: 'SSH 服务', name: 'SSH 空密码',
    cmd: 'sshd -T 2>/dev/null | awk \'$1=="permitemptypasswords"{print $2}\'',
    evaluate: (o) => (firstLine(o) === 'yes'
      ? fail('SSH 允许空密码登录')
      : pass('禁止空密码')),
  },
  {
    id: 'sshactive', category: 'SSH 服务', name: 'sshd 服务状态',
    cmd: 'systemctl is-active sshd 2>/dev/null || systemctl is-active ssh 2>/dev/null',
    evaluate: (o) => info(firstLine(o) === 'active' ? '运行中' : `状态: ${firstLine(o) || '未知'}`),
  },

  // ==================== 网络风险 ====================
  {
    id: 'ports', category: '网络风险', name: '监听端口',
    cmd: "ss -tulnH 2>/dev/null | awk '{print $5}' | awk -F: '{print $NF}' | sort -un | tr '\\n' ' '",
    evaluate: (o) => info(o.trim() ? `监听端口: ${o.trim().slice(0, 120)}` : '未获取到监听端口'),
  },
  {
    id: 'riskyports', category: '网络风险', name: '高危端口',
    cmd: "ss -tulnH 2>/dev/null | awk '{print $5}' | awk -F: '{print $NF}' | sort -un | grep -xE '21|23|512|513|514|5900|2375' | tr '\\n' ' '",
    evaluate: (o) => (o.trim()
      ? fail(`高危端口开放: ${o.trim()}（telnet/ftp/rlogin/vnc/docker）`)
      : pass('无高危端口')),
  },
  {
    id: 'ipfwd', category: '网络风险', name: 'IP 转发',
    cmd: 'sysctl -n net.ipv4.ip_forward',
    evaluate: (o) => (firstLine(o) === '1'
      ? warn('IPv4 转发开启（确认是否需要）')
      : pass('未开启')),
  },
  {
    id: 'firewall', category: '网络风险', name: '防火墙',
    cmd: 'systemctl is-active firewalld 2>/dev/null || echo inactive',
    evaluate: (o) => (firstLine(o) === 'active'
      ? pass('firewalld 运行中')
      : warn('firewalld 未运行')),
  },
  {
    id: 'ip6fwd', category: '网络风险', name: 'IPv6 转发',
    cmd: 'sysctl -n net.ipv6.conf.all.forwarding',
    evaluate: (o) => (firstLine(o) === '1'
      ? warn('IPv6 转发开启（确认是否需要）')
      : pass('未开启')),
  },

  // ==================== 文件系统 ====================
  {
    id: 'suid', category: '文件系统', name: 'SUID 文件',
    cmd: 'find / -xdev -type f -perm -4000 2>/dev/null | wc -l',
    evaluate: (o) => {
      const n = parseInt(firstLine(o), 10) || 0;
      return n <= 25
        ? pass(`常规 SUID 文件 ${n} 个`)
        : warn(`SUID 文件 ${n} 个（超出常规，人工确认）`);
    },
  },
  {
    id: 'sgid', category: '文件系统', name: 'SGID 文件',
    cmd: 'find / -xdev -type f -perm -2000 2>/dev/null | wc -l',
    evaluate: (o) => {
      const n = parseInt(firstLine(o), 10) || 0;
      return n <= 15
        ? pass(`常规 SGID 文件 ${n} 个`)
        : warn(`SGID 文件 ${n} 个（超出常规，人工确认）`);
    },
  },
  {
    id: 'wwetc', category: '文件系统', name: '/etc 全局可写文件',
    cmd: 'find /etc -xdev -type f -perm -0002 2>/dev/null | head -5',
    evaluate: (o) => (o.trim()
      ? fail(`全局可写: ${o.trim().replace(/\n/g, ', ')}`)
      : pass('无全局可写配置')),
  },
  {
    id: 'nouser', category: '文件系统', name: '无主文件',
    cmd: 'find / -xdev \\( -nouser -o -nogroup \\) 2>/dev/null | head -5',
    evaluate: (o) => (o.trim()
      ? warn(`无主文件: ${o.trim().replace(/\n/g, ', ').slice(0, 100)}`)
      : pass('无无主文件')),
  },
  {
    id: 'tmpsticky', category: '文件系统', name: '/tmp 粘滞位',
    cmd: 'stat -c %a /tmp',
    evaluate: (o) => (firstLine(o).endsWith('1') || firstLine(o) === '1777'
      ? pass(`模式 ${firstLine(o)}（含粘滞位）`)
      : warn(`模式 ${firstLine(o)}（缺粘滞位）`)),
  },

  // ==================== 防护与内核 ====================
  {
    id: 'selinux', category: '防护与内核', name: 'SELinux',
    cmd: 'getenforce 2>/dev/null || echo Disabled',
    evaluate: (o) => {
      const v = firstLine(o);
      if (v === 'Enforcing') return pass('Enforcing');
      if (v === 'Permissive') return warn('Permissive（仅记录不拦截）');
      return fail('Disabled');
    },
  },
  {
    id: 'auditd', category: '防护与内核', name: '审计服务',
    cmd: 'systemctl is-active auditd 2>/dev/null',
    evaluate: (o) => (firstLine(o) === 'active'
      ? pass('auditd 运行中')
      : warn('auditd 未运行')),
  },
  {
    id: 'aslr', category: '防护与内核', name: '地址随机化',
    cmd: 'sysctl -n kernel.randomize_va_space',
    evaluate: (o) => (firstLine(o) === '2'
      ? pass('完全随机化')
      : fail(`当前值 ${firstLine(o)}`)),
  },
  {
    id: 'suiddump', category: '防护与内核', name: 'SUID 核心转储',
    cmd: 'sysctl -n fs.suid_dumpable',
    evaluate: (o) => (firstLine(o) === '0'
      ? pass('已禁用')
      : warn(`当前值 ${firstLine(o)}`)),
  },
  {
    id: 'dmesgres', category: '防护与内核', name: 'dmesg 限制',
    cmd: 'sysctl -n kernel.dmesg_restrict',
    evaluate: (o) => (firstLine(o) === '1'
      ? pass('已限制')
      : warn('未限制')),
  },

  // ==================== 定时任务 ====================
  {
    id: 'rootcron', category: '定时任务', name: 'root 计划任务',
    cmd: 'crontab -l 2>/dev/null | grep -c .',
    evaluate: (o) => {
      const n = parseInt(firstLine(o), 10) || 0;
      return n === 0 ? info('无') : warn(`root 有 ${n} 条计划任务（人工确认）`);
    },
  },
  {
    id: 'crondfiles', category: '定时任务', name: '/etc/cron.d',
    cmd: "ls /etc/cron.d/ 2>/dev/null | tr '\\n' ' '",
    evaluate: (o) => info(o.trim() ? `条目: ${o.trim()}` : '空'),
  },

  // ==================== 日志 ====================
  {
    id: 'journald', category: '日志', name: '日志持久化',
    cmd: '[ -d /var/log/journal ] && echo persistent || echo volatile',
    evaluate: (o) => (firstLine(o) === 'persistent'
      ? pass('持久化')
      : warn('易失（重启丢失）')),
  },
  {
    id: 'rsyslog', category: '日志', name: 'rsyslog',
    cmd: 'systemctl is-active rsyslog 2>/dev/null',
    evaluate: (o) => (firstLine(o) === 'active'
      ? pass('运行中')
      : info(`状态: ${firstLine(o) || '未安装'}`)),
  },
  {
    id: 'lastlogins', category: '日志', name: '最近登录',
    cmd: 'last -n 5 2>/dev/null | head -5',
    evaluate: (o) => info(o.trim() ? o.trim().split('\n')[0] : '无记录'),
  },

  // ==================== 进程 ====================
  {
    id: 'miner', category: '进程', name: '挖矿特征进程',
    cmd: "ps aux | grep -E 'xmrig|cryptonight|minerd|kdevtmpfsi' | grep -vc grep",
    evaluate: (o) => ((parseInt(firstLine(o), 10) || 0) > 0
      ? fail('发现挖矿特征进程！')
      : pass('未发现')),
  },
  {
    id: 'zombie', category: '进程', name: '僵尸进程',
    cmd: "ps -eo stat | grep -c '^Z'",
    evaluate: (o) => ((parseInt(firstLine(o), 10) || 0) > 0
      ? warn(`${firstLine(o)} 个僵尸进程`)
      : pass('无')),
  },
];
