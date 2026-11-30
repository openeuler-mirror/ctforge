// 主机加固基线清单：数据与页面分离，便于逐条补充。
// 每条 = { check 只读探测, expect 期望值, harden 加固命令 }，
// 页面逐条比对展示、逐条或批量加固。

export interface HardItem {
  key: string;
  group: string;
  name: string;
  desc: string;
  check: string;   // 只读检查命令：stdout 与 expect 比对
  expect: string;  // 期望 stdout（trim 后全等）
  harden: string;  // 加固命令（exit 0 视为成功）
  state: 'none' | 'pass' | 'fail' | 'error';
  detail: string;  // 检查/加固输出摘要
}

/* 加固项清单（温和项：绝不锁死主机——不禁用密码登录、不 chattr） */
export const PLAYBOOK: Omit<HardItem, 'state' | 'detail'>[] = [
  // ---- 内核 ----
  {
    key: 'kptr_restrict', group: '内核', name: '内核指针泄露限制', desc: 'kernel.kptr_restrict=2',
    check: 'sysctl -n kernel.kptr_restrict', expect: '2',
    harden: "sysctl -w kernel.kptr_restrict=2 && grep -q '^kernel.kptr_restrict' /etc/sysctl.conf || echo 'kernel.kptr_restrict = 2' >> /etc/sysctl.conf",
  },
  {
    key: 'dmesg_restrict', group: '内核', name: 'dmesg 限制', desc: 'kernel.dmesg_restrict=1',
    check: 'sysctl -n kernel.dmesg_restrict', expect: '1',
    harden: "sysctl -w kernel.dmesg_restrict=1 && grep -q '^kernel.dmesg_restrict' /etc/sysctl.conf || echo 'kernel.dmesg_restrict = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'bpf_disabled', group: '内核', name: '非特权 BPF 禁用', desc: 'kernel.unprivileged_bpf_disabled=1',
    check: 'sysctl -n kernel.unprivileged_bpf_disabled', expect: '1',
    harden: "sysctl -w kernel.unprivileged_bpf_disabled=1 && grep -q '^kernel.unprivileged_bpf_disabled' /etc/sysctl.conf || echo 'kernel.unprivileged_bpf_disabled = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'ptrace_scope', group: '内核', name: 'ptrace 范围限制', desc: 'kernel.yama.ptrace_scope=1',
    check: 'sysctl -n kernel.yama.ptrace_scope', expect: '1',
    harden: "sysctl -w kernel.yama.ptrace_scope=1 && grep -q '^kernel.yama.ptrace_scope' /etc/sysctl.conf || echo 'kernel.yama.ptrace_scope = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'protected_symlinks', group: '内核', name: '符号链接保护', desc: 'fs.protected_symlinks=1',
    check: 'sysctl -n fs.protected_symlinks', expect: '1',
    harden: "sysctl -w fs.protected_symlinks=1 && grep -q '^fs.protected_symlinks' /etc/sysctl.conf || echo 'fs.protected_symlinks = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'protected_hardlinks', group: '内核', name: '硬链接保护', desc: 'fs.protected_hardlinks=1',
    check: 'sysctl -n fs.protected_hardlinks', expect: '1',
    harden: "sysctl -w fs.protected_hardlinks=1 && grep -q '^fs.protected_hardlinks' /etc/sysctl.conf || echo 'fs.protected_hardlinks = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'suid_dumpable', group: '内核', name: 'SUID 核心转储禁用', desc: 'fs.suid_dumpable=0',
    check: 'sysctl -n fs.suid_dumpable', expect: '0',
    harden: "sysctl -w fs.suid_dumpable=0 && grep -q '^fs.suid_dumpable' /etc/sysctl.conf || echo 'fs.suid_dumpable = 0' >> /etc/sysctl.conf",
  },

  {
    key: "kernel_perf_event_paranoid", group: "内核", name: "perf 事件限制", desc: "kernel.perf_event_paranoid=3",
    check: "sysctl -n kernel.perf_event_paranoid", expect: "3",
    harden: "sysctl -w kernel.perf_event_paranoid=3 && grep -q '^kernel.perf_event_paranoid' /etc/sysctl.conf || echo 'kernel.perf_event_paranoid = 3' >> /etc/sysctl.conf",
  },
  {
    key: "kernel_kexec_load_disabled", group: "内核", name: "kexec 加载限制", desc: "kernel.kexec_load_disabled=1",
    check: "sysctl -n kernel.kexec_load_disabled", expect: "1",
    harden: "sysctl -w kernel.kexec_load_disabled=1 && grep -q '^kernel.kexec_load_disabled' /etc/sysctl.conf || echo 'kernel.kexec_load_disabled = 1' >> /etc/sysctl.conf",
  },
  {
    key: "kernel_randomize_va_space", group: "内核", name: "地址随机化", desc: "kernel.randomize_va_space=2",
    check: "sysctl -n kernel.randomize_va_space", expect: "2",
    harden: "sysctl -w kernel.randomize_va_space=2 && grep -q '^kernel.randomize_va_space' /etc/sysctl.conf || echo 'kernel.randomize_va_space = 2' >> /etc/sysctl.conf",
  },
  {
    key: "kernel_sysrq", group: "内核", name: "SysRq 键禁用", desc: "kernel.sysrq=0",
    check: "sysctl -n kernel.sysrq", expect: "0",
    harden: "sysctl -w kernel.sysrq=0 && grep -q '^kernel.sysrq' /etc/sysctl.conf || echo 'kernel.sysrq = 0' >> /etc/sysctl.conf",
  },
  {
    key: "kernel_ctrl-alt-del", group: "内核", name: "Ctrl-Alt-Del 重启禁用", desc: "kernel.ctrl-alt-del=0",
    check: "sysctl -n kernel.ctrl-alt-del", expect: "0",
    harden: "sysctl -w kernel.ctrl-alt-del=0 && grep -q '^kernel.ctrl-alt-del' /etc/sysctl.conf || echo 'kernel.ctrl-alt-del = 0' >> /etc/sysctl.conf",
  },
  {
    key: "fs_protected_fifos", group: "内核", name: "FIFO 保护", desc: "fs.protected_fifos=1",
    check: "sysctl -n fs.protected_fifos", expect: "1",
    harden: "sysctl -w fs.protected_fifos=1 && grep -q '^fs.protected_fifos' /etc/sysctl.conf || echo 'fs.protected_fifos = 1' >> /etc/sysctl.conf",
  },
  {
    key: "fs_protected_regular", group: "内核", name: "常规文件保护", desc: "fs.protected_regular=2",
    check: "sysctl -n fs.protected_regular", expect: "2",
    harden: "sysctl -w fs.protected_regular=2 && grep -q '^fs.protected_regular' /etc/sysctl.conf || echo 'fs.protected_regular = 2' >> /etc/sysctl.conf",
  },
  // ---- 网络 ----
  {
    key: 'rp_filter', group: '网络', name: '反向路径校验', desc: 'net.ipv4.conf.all.rp_filter=1',
    check: 'sysctl -n net.ipv4.conf.all.rp_filter', expect: '1',
    harden: "sysctl -w net.ipv4.conf.all.rp_filter=1 && grep -q '^net.ipv4.conf.all.rp_filter' /etc/sysctl.conf || echo 'net.ipv4.conf.all.rp_filter = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'accept_redirects', group: '网络', name: 'ICMP 重定向拒绝', desc: 'net.ipv4.conf.all.accept_redirects=0',
    check: 'sysctl -n net.ipv4.conf.all.accept_redirects', expect: '0',
    harden: "sysctl -w net.ipv4.conf.all.accept_redirects=0 && grep -q '^net.ipv4.conf.all.accept_redirects' /etc/sysctl.conf || echo 'net.ipv4.conf.all.accept_redirects = 0' >> /etc/sysctl.conf",
  },
  {
    key: 'source_route', group: '网络', name: '源路由拒绝', desc: 'net.ipv4.conf.all.accept_source_route=0',
    check: 'sysctl -n net.ipv4.conf.all.accept_source_route', expect: '0',
    harden: "sysctl -w net.ipv4.conf.all.accept_source_route=0 && grep -q '^net.ipv4.conf.all.accept_source_route' /etc/sysctl.conf || echo 'net.ipv4.conf.all.accept_source_route = 0' >> /etc/sysctl.conf",
  },
  {
    key: 'syncookies', group: '网络', name: 'SYN Cookie 防护', desc: 'net.ipv4.tcp_syncookies=1',
    check: 'sysctl -n net.ipv4.tcp_syncookies', expect: '1',
    harden: "sysctl -w net.ipv4.tcp_syncookies=1 && grep -q '^net.ipv4.tcp_syncookies' /etc/sysctl.conf || echo 'net.ipv4.tcp_syncookies = 1' >> /etc/sysctl.conf",
  },
  {
    key: 'icmp_echo_ignore_broadcasts', group: '网络', name: '广播 Ping 忽略', desc: 'net.ipv4.icmp_echo_ignore_broadcasts=1',
    check: 'sysctl -n net.ipv4.icmp_echo_ignore_broadcasts', expect: '1',
    harden: "sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1 && grep -q '^net.ipv4.icmp_echo_ignore_broadcasts' /etc/sysctl.conf || echo 'net.ipv4.icmp_echo_ignore_broadcasts = 1' >> /etc/sysctl.conf",
  },

  {
    key: "net_core_bpf_jit_harden", group: "网络", name: "BPF JIT 加固", desc: "net.core.bpf_jit_harden=2",
    check: "sysctl -n net.core.bpf_jit_harden", expect: "2",
    harden: "sysctl -w net.core.bpf_jit_harden=2 && grep -q '^net.core.bpf_jit_harden' /etc/sysctl.conf || echo 'net.core.bpf_jit_harden = 2' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_conf_all_secure_redirects", group: "网络", name: "安全重定向拒绝（all）", desc: "net.ipv4.conf.all.secure_redirects=0",
    check: "sysctl -n net.ipv4.conf.all.secure_redirects", expect: "0",
    harden: "sysctl -w net.ipv4.conf.all.secure_redirects=0 && grep -q '^net.ipv4.conf.all.secure_redirects' /etc/sysctl.conf || echo 'net.ipv4.conf.all.secure_redirects = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_conf_all_send_redirects", group: "网络", name: "重定向发送禁止（all）", desc: "net.ipv4.conf.all.send_redirects=0",
    check: "sysctl -n net.ipv4.conf.all.send_redirects", expect: "0",
    harden: "sysctl -w net.ipv4.conf.all.send_redirects=0 && grep -q '^net.ipv4.conf.all.send_redirects' /etc/sysctl.conf || echo 'net.ipv4.conf.all.send_redirects = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_conf_all_log_martians", group: "网络", name: "火星包记录（all）", desc: "net.ipv4.conf.all.log_martians=1",
    check: "sysctl -n net.ipv4.conf.all.log_martians", expect: "1",
    harden: "sysctl -w net.ipv4.conf.all.log_martians=1 && grep -q '^net.ipv4.conf.all.log_martians' /etc/sysctl.conf || echo 'net.ipv4.conf.all.log_martians = 1' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_conf_all_proxy_arp", group: "网络", name: "代理 ARP 禁用（all）", desc: "net.ipv4.conf.all.proxy_arp=0",
    check: "sysctl -n net.ipv4.conf.all.proxy_arp", expect: "0",
    harden: "sysctl -w net.ipv4.conf.all.proxy_arp=0 && grep -q '^net.ipv4.conf.all.proxy_arp' /etc/sysctl.conf || echo 'net.ipv4.conf.all.proxy_arp = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_conf_default_rp_filter", group: "网络", name: "反向路径校验（default）", desc: "net.ipv4.conf.default.rp_filter=1",
    check: "sysctl -n net.ipv4.conf.default.rp_filter", expect: "1",
    harden: "sysctl -w net.ipv4.conf.default.rp_filter=1 && grep -q '^net.ipv4.conf.default.rp_filter' /etc/sysctl.conf || echo 'net.ipv4.conf.default.rp_filter = 1' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_conf_default_accept_redirects", group: "网络", name: "ICMP 重定向拒绝（default）", desc: "net.ipv4.conf.default.accept_redirects=0",
    check: "sysctl -n net.ipv4.conf.default.accept_redirects", expect: "0",
    harden: "sysctl -w net.ipv4.conf.default.accept_redirects=0 && grep -q '^net.ipv4.conf.default.accept_redirects' /etc/sysctl.conf || echo 'net.ipv4.conf.default.accept_redirects = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_conf_default_secure_redirects", group: "网络", name: "安全重定向拒绝（default）", desc: "net.ipv4.conf.default.secure_redirects=0",
    check: "sysctl -n net.ipv4.conf.default.secure_redirects", expect: "0",
    harden: "sysctl -w net.ipv4.conf.default.secure_redirects=0 && grep -q '^net.ipv4.conf.default.secure_redirects' /etc/sysctl.conf || echo 'net.ipv4.conf.default.secure_redirects = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_conf_default_send_redirects", group: "网络", name: "重定向发送禁止（default）", desc: "net.ipv4.conf.default.send_redirects=0",
    check: "sysctl -n net.ipv4.conf.default.send_redirects", expect: "0",
    harden: "sysctl -w net.ipv4.conf.default.send_redirects=0 && grep -q '^net.ipv4.conf.default.send_redirects' /etc/sysctl.conf || echo 'net.ipv4.conf.default.send_redirects = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_conf_default_accept_source_route", group: "网络", name: "源路由拒绝（default）", desc: "net.ipv4.conf.default.accept_source_route=0",
    check: "sysctl -n net.ipv4.conf.default.accept_source_route", expect: "0",
    harden: "sysctl -w net.ipv4.conf.default.accept_source_route=0 && grep -q '^net.ipv4.conf.default.accept_source_route' /etc/sysctl.conf || echo 'net.ipv4.conf.default.accept_source_route = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_conf_default_log_martians", group: "网络", name: "火星包记录（default）", desc: "net.ipv4.conf.default.log_martians=1",
    check: "sysctl -n net.ipv4.conf.default.log_martians", expect: "1",
    harden: "sysctl -w net.ipv4.conf.default.log_martians=1 && grep -q '^net.ipv4.conf.default.log_martians' /etc/sysctl.conf || echo 'net.ipv4.conf.default.log_martians = 1' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_conf_default_proxy_arp", group: "网络", name: "代理 ARP 禁用（default）", desc: "net.ipv4.conf.default.proxy_arp=0",
    check: "sysctl -n net.ipv4.conf.default.proxy_arp", expect: "0",
    harden: "sysctl -w net.ipv4.conf.default.proxy_arp=0 && grep -q '^net.ipv4.conf.default.proxy_arp' /etc/sysctl.conf || echo 'net.ipv4.conf.default.proxy_arp = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_icmp_ignore_bogus_error_responses", group: "网络", name: "伪造 ICMP 错误忽略", desc: "net.ipv4.icmp_ignore_bogus_error_responses=1",
    check: "sysctl -n net.ipv4.icmp_ignore_bogus_error_responses", expect: "1",
    harden: "sysctl -w net.ipv4.icmp_ignore_bogus_error_responses=1 && grep -q '^net.ipv4.icmp_ignore_bogus_error_responses' /etc/sysctl.conf || echo 'net.ipv4.icmp_ignore_bogus_error_responses = 1' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_tcp_rfc1337", group: "网络", name: "RFC1337 挑战响应", desc: "net.ipv4.tcp_rfc1337=1",
    check: "sysctl -n net.ipv4.tcp_rfc1337", expect: "1",
    harden: "sysctl -w net.ipv4.tcp_rfc1337=1 && grep -q '^net.ipv4.tcp_rfc1337' /etc/sysctl.conf || echo 'net.ipv4.tcp_rfc1337 = 1' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_ip_forward", group: "网络", name: "IP 转发禁用", desc: "net.ipv4.ip_forward=0",
    check: "sysctl -n net.ipv4.ip_forward", expect: "0",
    harden: "sysctl -w net.ipv4.ip_forward=0 && grep -q '^net.ipv4.ip_forward' /etc/sysctl.conf || echo 'net.ipv4.ip_forward = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv4_tcp_timestamps", group: "网络", name: "TCP 时间戳禁用", desc: "net.ipv4.tcp_timestamps=0",
    check: "sysctl -n net.ipv4.tcp_timestamps", expect: "0",
    harden: "sysctl -w net.ipv4.tcp_timestamps=0 && grep -q '^net.ipv4.tcp_timestamps' /etc/sysctl.conf || echo 'net.ipv4.tcp_timestamps = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv6_conf_all_forwarding", group: "网络", name: "IPv6 转发禁用（all）", desc: "net.ipv6.conf.all.forwarding=0",
    check: "sysctl -n net.ipv6.conf.all.forwarding", expect: "0",
    harden: "sysctl -w net.ipv6.conf.all.forwarding=0 && grep -q '^net.ipv6.conf.all.forwarding' /etc/sysctl.conf || echo 'net.ipv6.conf.all.forwarding = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv6_conf_all_accept_ra", group: "网络", name: "IPv6 路由通告拒绝（all）", desc: "net.ipv6.conf.all.accept_ra=0",
    check: "sysctl -n net.ipv6.conf.all.accept_ra", expect: "0",
    harden: "sysctl -w net.ipv6.conf.all.accept_ra=0 && grep -q '^net.ipv6.conf.all.accept_ra' /etc/sysctl.conf || echo 'net.ipv6.conf.all.accept_ra = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv6_conf_all_accept_redirects", group: "网络", name: "IPv6 重定向拒绝（all）", desc: "net.ipv6.conf.all.accept_redirects=0",
    check: "sysctl -n net.ipv6.conf.all.accept_redirects", expect: "0",
    harden: "sysctl -w net.ipv6.conf.all.accept_redirects=0 && grep -q '^net.ipv6.conf.all.accept_redirects' /etc/sysctl.conf || echo 'net.ipv6.conf.all.accept_redirects = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv6_conf_all_accept_source_route", group: "网络", name: "IPv6 源路由拒绝（all）", desc: "net.ipv6.conf.all.accept_source_route=0",
    check: "sysctl -n net.ipv6.conf.all.accept_source_route", expect: "0",
    harden: "sysctl -w net.ipv6.conf.all.accept_source_route=0 && grep -q '^net.ipv6.conf.all.accept_source_route' /etc/sysctl.conf || echo 'net.ipv6.conf.all.accept_source_route = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv6_conf_default_forwarding", group: "网络", name: "IPv6 转发禁用（default）", desc: "net.ipv6.conf.default.forwarding=0",
    check: "sysctl -n net.ipv6.conf.default.forwarding", expect: "0",
    harden: "sysctl -w net.ipv6.conf.default.forwarding=0 && grep -q '^net.ipv6.conf.default.forwarding' /etc/sysctl.conf || echo 'net.ipv6.conf.default.forwarding = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv6_conf_default_accept_ra", group: "网络", name: "IPv6 路由通告拒绝（default）", desc: "net.ipv6.conf.default.accept_ra=0",
    check: "sysctl -n net.ipv6.conf.default.accept_ra", expect: "0",
    harden: "sysctl -w net.ipv6.conf.default.accept_ra=0 && grep -q '^net.ipv6.conf.default.accept_ra' /etc/sysctl.conf || echo 'net.ipv6.conf.default.accept_ra = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv6_conf_default_accept_redirects", group: "网络", name: "IPv6 重定向拒绝（default）", desc: "net.ipv6.conf.default.accept_redirects=0",
    check: "sysctl -n net.ipv6.conf.default.accept_redirects", expect: "0",
    harden: "sysctl -w net.ipv6.conf.default.accept_redirects=0 && grep -q '^net.ipv6.conf.default.accept_redirects' /etc/sysctl.conf || echo 'net.ipv6.conf.default.accept_redirects = 0' >> /etc/sysctl.conf",
  },
  {
    key: "net_ipv6_conf_default_accept_source_route", group: "网络", name: "IPv6 源路由拒绝（default）", desc: "net.ipv6.conf.default.accept_source_route=0",
    check: "sysctl -n net.ipv6.conf.default.accept_source_route", expect: "0",
    harden: "sysctl -w net.ipv6.conf.default.accept_source_route=0 && grep -q '^net.ipv6.conf.default.accept_source_route' /etc/sysctl.conf || echo 'net.ipv6.conf.default.accept_source_route = 0' >> /etc/sysctl.conf",
  },
  // ---- SSH ----
  {
    key: 'ssh_root', group: 'SSH', name: 'root 密码登录禁用', desc: 'PermitRootLogin prohibit-password',
    check: "sshd -T 2>/dev/null | awk '$1==\"permitrootlogin\"{print $2}' || grep -E '^PermitRootLogin' /etc/ssh/sshd_config",
    expect: 'prohibit-password',
    harden: "mkdir -p /etc/ssh/sshd_config.d && echo 'PermitRootLogin prohibit-password' > /etc/ssh/sshd_config.d/50-hardening.conf && systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: 'ssh_maxauth', group: 'SSH', name: '认证尝试上限', desc: 'MaxAuthTries 4',
    check: "sshd -T 2>/dev/null | awk '$1==\"maxauthtries\"{print $2}'",
    expect: '4',
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^MaxAuthTries' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'MaxAuthTries 4' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },

  {
    key: "logingracetime", group: "SSH", name: "登录宽限期收敛", desc: "LoginGraceTime 60",
    check: "sshd -T 2>/dev/null | awk '$1==\"logingracetime\"{print $2}'", expect: "60",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^LoginGraceTime' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'LoginGraceTime 60' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "clientaliveinterval", group: "SSH", name: "客户端存活探测间隔", desc: "ClientAliveInterval 900",
    check: "sshd -T 2>/dev/null | awk '$1==\"clientaliveinterval\"{print $2}'", expect: "900",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^ClientAliveInterval' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'ClientAliveInterval 900' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "clientalivecountmax", group: "SSH", name: "客户端存活探测上限", desc: "ClientAliveCountMax 0",
    check: "sshd -T 2>/dev/null | awk '$1==\"clientalivecountmax\"{print $2}'", expect: "0",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^ClientAliveCountMax' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'ClientAliveCountMax 0' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "x11forwarding", group: "SSH", name: "X11 转发禁用", desc: "X11Forwarding no",
    check: "sshd -T 2>/dev/null | awk '$1==\"x11forwarding\"{print $2}'", expect: "no",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^X11Forwarding' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'X11Forwarding no' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "maxstartups", group: "SSH", name: "并发未认证连接限制", desc: "MaxStartups 10:30:60",
    check: "sshd -T 2>/dev/null | awk '$1==\"maxstartups\"{print $2}'", expect: "10:30:60",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^MaxStartups' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'MaxStartups 10:30:60' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "allowagentforwarding", group: "SSH", name: "SSH agent 转发禁用", desc: "AllowAgentForwarding no",
    check: "sshd -T 2>/dev/null | awk '$1==\"allowagentforwarding\"{print $2}'", expect: "no",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^AllowAgentForwarding' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'AllowAgentForwarding no' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "strictmodes", group: "SSH", name: "严格模式", desc: "StrictModes yes",
    check: "sshd -T 2>/dev/null | awk '$1==\"strictmodes\"{print $2}'", expect: "yes",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^StrictModes' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'StrictModes yes' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "permitemptypasswords", group: "SSH", name: "空密码禁止", desc: "PermitEmptyPasswords no",
    check: "sshd -T 2>/dev/null | awk '$1==\"permitemptypasswords\"{print $2}'", expect: "no",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^PermitEmptyPasswords' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'PermitEmptyPasswords no' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "ignorerhosts", group: "SSH", name: "rhosts 忽略", desc: "IgnoreRhosts yes",
    check: "sshd -T 2>/dev/null | awk '$1==\"ignorerhosts\"{print $2}'", expect: "yes",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^IgnoreRhosts' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'IgnoreRhosts yes' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "hostbasedauthentication", group: "SSH", name: "基于主机认证禁用", desc: "HostbasedAuthentication no",
    check: "sshd -T 2>/dev/null | awk '$1==\"hostbasedauthentication\"{print $2}'", expect: "no",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^HostbasedAuthentication' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'HostbasedAuthentication no' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "sshd_banner", group: "SSH", name: "登录横幅", desc: "Banner /etc/issue.net",
    check: "sshd -T 2>/dev/null | awk '$1==\"banner\"{print $2}'", expect: "/etc/issue.net",
    harden: "echo 'Authorized access only.' > /etc/issue.net && mkdir -p /etc/ssh/sshd_config.d && grep -q '^Banner' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'Banner /etc/issue.net' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "gssapiauthentication", group: "SSH", name: "GSSAPI 认证禁用", desc: "GSSAPIAuthentication no",
    check: "sshd -T 2>/dev/null | awk '$1==\"gssapiauthentication\"{print $2}'", expect: "no",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^GSSAPIAuthentication' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'GSSAPIAuthentication no' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "usedns", group: "SSH", name: "DNS 反查禁用", desc: "UseDNS no",
    check: "sshd -T 2>/dev/null | awk '$1==\"usedns\"{print $2}'", expect: "no",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^UseDNS' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'UseDNS no' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  {
    key: "compression", group: "SSH", name: "压缩延迟到认证后", desc: "Compression delayed",
    check: "sshd -T 2>/dev/null | awk '$1==\"compression\"{print $2}'", expect: "delayed",
    harden: "mkdir -p /etc/ssh/sshd_config.d && grep -q '^Compression' /etc/ssh/sshd_config.d/50-hardening.conf || echo 'Compression delayed' >> /etc/ssh/sshd_config.d/50-hardening.conf; systemctl reload sshd || systemctl reload ssh",
  },
  // ---- 文件 ----
  {
    key: 'shadow_perm', group: '文件', name: 'shadow 权限收敛', desc: '/etc/shadow 600',
    check: 'stat -c %a /etc/shadow', expect: '600',
    harden: 'chmod 600 /etc/shadow',
  },
  {
    key: 'gshadow_perm', group: '文件', name: 'gshadow 权限收敛', desc: '/etc/gshadow 600',
    check: 'stat -c %a /etc/gshadow', expect: '600',
    harden: 'chmod 600 /etc/gshadow',
  },

  {
    key: "perm_passwd", group: "文件", name: "passwd 权限收敛", desc: "/etc/passwd 644",
    check: "stat -c %a /etc/passwd", expect: "644",
    harden: "chmod 644 /etc/passwd",
  },
  {
    key: "perm_group", group: "文件", name: "group 权限收敛", desc: "/etc/group 644",
    check: "stat -c %a /etc/group", expect: "644",
    harden: "chmod 644 /etc/group",
  },
  {
    key: "perm_ssh_host_keys", group: "文件", name: "SSH 私钥权限收敛", desc: "/etc/ssh/ssh_host_*_key 600",
    check: "find /etc/ssh -name 'ssh_host_*_key' ! -perm 600 | wc -l", expect: "0",
    harden: "find /etc/ssh -name 'ssh_host_*_key' -exec chmod 600 {} +",
  },
  {
    key: "perm_sshd_config", group: "文件", name: "sshd_config 权限收敛", desc: "/etc/ssh/sshd_config 600",
    check: "stat -c %a /etc/ssh/sshd_config", expect: "600",
    harden: "chmod 600 /etc/ssh/sshd_config",
  },
  {
    key: "perm_crontab", group: "文件", name: "crontab 权限收敛", desc: "/etc/crontab 600",
    check: "stat -c %a /etc/crontab", expect: "600",
    harden: "chmod 600 /etc/crontab",
  },
  {
    key: "perm_cron_d", group: "文件", name: "cron.d 目录权限收敛", desc: "/etc/cron.d 700",
    check: "stat -c %a /etc/cron.d", expect: "700",
    harden: "chmod 700 /etc/cron.d",
  },
  {
    key: "perm_sudoers", group: "文件", name: "sudoers 权限收敛", desc: "/etc/sudoers 440",
    check: "stat -c %a /etc/sudoers", expect: "440",
    harden: "chmod 440 /etc/sudoers",
  },
  {
    key: "perm_opasswd", group: "文件", name: "旧密码库权限收敛", desc: "/etc/security/opasswd 600",
    check: "stat -c %a /etc/security/opasswd", expect: "600",
    harden: "chmod 600 /etc/security/opasswd",
  },
  {
    key: "perm_grubenv", group: "文件", name: "grub 环境权限收敛", desc: "/boot/grub2/grubenv 600",
    check: "stat -c %a /boot/grub2/grubenv", expect: "600",
    harden: "chmod 600 /boot/grub2/grubenv",
  },
  // ---- 会话 ----
  {
    key: 'tmout', group: '会话', name: '登录会话超时', desc: 'TMOUT=600（10 分钟无操作自动登出）',
    check: 'test -f /etc/profile.d/tmout.sh && grep -q TMOUT=600 /etc/profile.d/tmout.sh && echo yes',
    expect: 'yes',
    harden: "echo 'export TMOUT=600' > /etc/profile.d/tmout.sh && chmod 644 /etc/profile.d/tmout.sh",
  },

  {
    key: "histtimeformat", group: "会话", name: "历史记录时间戳", desc: "HISTTIMEFORMAT（history 带时间）",
    check: "test -f /etc/profile.d/history.sh && grep -q HISTTIMEFORMAT /etc/profile.d/history.sh && echo ok", expect: "ok",
    harden: "echo \"export HISTTIMEFORMAT='%F %T '\" > /etc/profile.d/history.sh && chmod 644 /etc/profile.d/history.sh",
  },
  {
    key: "pwq_minlen", group: "会话", name: "密码最小长度", desc: "pwquality minlen = 12",
    check: "grep -qs '^minlen' /etc/security/pwquality.conf && echo ok", expect: "ok",
    harden: "grep -q '^minlen' /etc/security/pwquality.conf || echo 'minlen = 12' >> /etc/security/pwquality.conf",
  },
  {
    key: "pwq_minclass", group: "会话", name: "密码字符类别数", desc: "pwquality minclass = 3",
    check: "grep -qs '^minclass' /etc/security/pwquality.conf && echo ok", expect: "ok",
    harden: "grep -q '^minclass' /etc/security/pwquality.conf || echo 'minclass = 3' >> /etc/security/pwquality.conf",
  },
  {
    key: "pwq_dcredit", group: "会话", name: "密码数字要求", desc: "pwquality dcredit = -1",
    check: "grep -qs '^dcredit' /etc/security/pwquality.conf && echo ok", expect: "ok",
    harden: "grep -q '^dcredit' /etc/security/pwquality.conf || echo 'dcredit = -1' >> /etc/security/pwquality.conf",
  },
  {
    key: "pwq_ucredit", group: "会话", name: "密码大写要求", desc: "pwquality ucredit = -1",
    check: "grep -qs '^ucredit' /etc/security/pwquality.conf && echo ok", expect: "ok",
    harden: "grep -q '^ucredit' /etc/security/pwquality.conf || echo 'ucredit = -1' >> /etc/security/pwquality.conf",
  },
  {
    key: "pwq_lcredit", group: "会话", name: "密码小写要求", desc: "pwquality lcredit = -1",
    check: "grep -qs '^lcredit' /etc/security/pwquality.conf && echo ok", expect: "ok",
    harden: "grep -q '^lcredit' /etc/security/pwquality.conf || echo 'lcredit = -1' >> /etc/security/pwquality.conf",
  },
  {
    key: "pwq_ocredit", group: "会话", name: "密码特殊字符要求", desc: "pwquality ocredit = -1",
    check: "grep -qs '^ocredit' /etc/security/pwquality.conf && echo ok", expect: "ok",
    harden: "grep -q '^ocredit' /etc/security/pwquality.conf || echo 'ocredit = -1' >> /etc/security/pwquality.conf",
  },
  {
    key: "pwq_maxrepeat", group: "会话", name: "密码重复字符限制", desc: "pwquality maxrepeat = 3",
    check: "grep -qs '^maxrepeat' /etc/security/pwquality.conf && echo ok", expect: "ok",
    harden: "grep -q '^maxrepeat' /etc/security/pwquality.conf || echo 'maxrepeat = 3' >> /etc/security/pwquality.conf",
  },
  {
    key: "passmaxdays", group: "会话", name: "密码最长有效期", desc: "/etc/login.defs PASS_MAX_DAYS 90",
    check: "awk '$1==\"PASS_MAX_DAYS\"{print $2}' /etc/login.defs", expect: "90",
    harden: "sed -i 's|^PASS_MAX_DAYS.*|PASS_MAX_DAYS\\t90|' /etc/login.defs",
  },
  {
    key: "passmindays", group: "会话", name: "密码最短使用期", desc: "/etc/login.defs PASS_MIN_DAYS 7",
    check: "awk '$1==\"PASS_MIN_DAYS\"{print $2}' /etc/login.defs", expect: "7",
    harden: "sed -i 's|^PASS_MIN_DAYS.*|PASS_MIN_DAYS\\t7|' /etc/login.defs",
  },
  {
    key: "passwarnage", group: "会话", name: "密码过期预警", desc: "/etc/login.defs PASS_WARN_AGE 7",
    check: "awk '$1==\"PASS_WARN_AGE\"{print $2}' /etc/login.defs", expect: "7",
    harden: "sed -i 's|^PASS_WARN_AGE.*|PASS_WARN_AGE\\t7|' /etc/login.defs",
  },
  {
    key: "faillock", group: "会话", name: "登录失败锁定", desc: "deny=5，unlock_time=900（15 分钟自动解锁）",
    check: "grep -qs '^deny' /etc/security/faillock.conf && echo ok", expect: "ok",
    harden: "grep -q '^deny' /etc/security/faillock.conf || { echo 'deny = 5'; echo 'unlock_time = 900'; } >> /etc/security/faillock.conf",
  },
  {
    key: "journald_persist", group: "会话", name: "日志持久化", desc: "journald Storage=persistent",
    check: "[ -d /var/log/journal ] && echo ok", expect: "ok",
    harden: "mkdir -p /var/log/journal && sed -i '/^#\\?Storage/d' /etc/systemd/journald.conf && echo 'Storage=persistent' >> /etc/systemd/journald.conf",
  },
  {
    key: "auditd", group: "会话", name: "审计服务启用", desc: "auditd enable + start",
    check: "systemctl is-enabled auditd 2>/dev/null", expect: "enabled",
    harden: "systemctl enable --now auditd",
  },
  // ---- 服务 ----

  {
    key: "svc_cups", group: "服务", name: "打印服务禁用", desc: "disable cups",
    check: "s=$(systemctl is-enabled cups 2>/dev/null) || s=absent; [ \"$s\" = disabled -o \"$s\" = absent ] && echo ok", expect: "ok",
    harden: "systemctl disable cups 2>/dev/null || true",
  },
  {
    key: "svc_autofs", group: "服务", name: "autofs 禁用", desc: "disable autofs",
    check: "s=$(systemctl is-enabled autofs 2>/dev/null) || s=absent; [ \"$s\" = disabled -o \"$s\" = absent ] && echo ok", expect: "ok",
    harden: "systemctl disable autofs 2>/dev/null || true",
  },
  {
    key: "svc_abrtd", group: "服务", name: "abrt 崩溃报告禁用", desc: "disable abrtd",
    check: "s=$(systemctl is-enabled abrtd 2>/dev/null) || s=absent; [ \"$s\" = disabled -o \"$s\" = absent ] && echo ok", expect: "ok",
    harden: "systemctl disable abrtd 2>/dev/null || true",
  },
  {
    key: "svc_postfix", group: "服务", name: "postfix 邮件服务禁用", desc: "disable postfix",
    check: "s=$(systemctl is-enabled postfix 2>/dev/null) || s=absent; [ \"$s\" = disabled -o \"$s\" = absent ] && echo ok", expect: "ok",
    harden: "systemctl disable postfix 2>/dev/null || true",
  },
  {
    key: "svc_avahi-daemon", group: "服务", name: "avahi 服务禁用", desc: "disable avahi-daemon",
    check: "s=$(systemctl is-enabled avahi-daemon 2>/dev/null) || s=absent; [ \"$s\" = disabled -o \"$s\" = absent ] && echo ok", expect: "ok",
    harden: "systemctl disable avahi-daemon 2>/dev/null || true",
  },
  // ---- 模块 ----
  {
    key: "bl_cramfs", group: "模块", name: "cramfs 文件系统禁用", desc: "blacklist cramfs",
    check: "grep -qs '^blacklist cramfs' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist cramfs' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
  {
    key: "bl_freevxfs", group: "模块", name: "freevxfs 文件系统禁用", desc: "blacklist freevxfs",
    check: "grep -qs '^blacklist freevxfs' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist freevxfs' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
  {
    key: "bl_jffs2", group: "模块", name: "jffs2 文件系统禁用", desc: "blacklist jffs2",
    check: "grep -qs '^blacklist jffs2' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist jffs2' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
  {
    key: "bl_hfs", group: "模块", name: "HFS 文件系统禁用", desc: "blacklist hfs",
    check: "grep -qs '^blacklist hfs' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist hfs' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
  {
    key: "bl_hfsplus", group: "模块", name: "HFS+ 文件系统禁用", desc: "blacklist hfsplus",
    check: "grep -qs '^blacklist hfsplus' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist hfsplus' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
  {
    key: "bl_squashfs", group: "模块", name: "squashfs 文件系统禁用", desc: "blacklist squashfs",
    check: "grep -qs '^blacklist squashfs' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist squashfs' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
  {
    key: "bl_udf", group: "模块", name: "UDF 文件系统禁用", desc: "blacklist udf",
    check: "grep -qs '^blacklist udf' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist udf' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
  {
    key: "bl_tipc", group: "模块", name: "TIPC 协议禁用", desc: "blacklist tipc",
    check: "grep -qs '^blacklist tipc' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist tipc' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
  {
    key: "bl_rds", group: "模块", name: "RDS 协议禁用", desc: "blacklist rds",
    check: "grep -qs '^blacklist rds' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist rds' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
  {
    key: "bl_dccp", group: "模块", name: "DCCP 协议禁用", desc: "blacklist dccp",
    check: "grep -qs '^blacklist dccp' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist dccp' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
  {
    key: "bl_bluetooth", group: "模块", name: "蓝牙禁用", desc: "blacklist bluetooth",
    check: "grep -qs '^blacklist bluetooth' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist bluetooth' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
  {
    key: "bl_sctp", group: "模块", name: "SCTP 协议禁用", desc: "blacklist sctp",
    check: "grep -qs '^blacklist sctp' /etc/modprobe.d/*.conf && echo ok", expect: "ok",
    harden: "mkdir -p /etc/modprobe.d && echo 'blacklist sctp' >> /etc/modprobe.d/50-hardening-blacklist.conf",
  },
];
