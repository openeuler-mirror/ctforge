import {
  AlarmIcon,
  CheckCircleIcon,
  MailIcon,
  CloudIcon,
  ControlPlatformIcon,
  DashboardIcon,
  FileIcon,
  LockOnIcon,
  NotificationIcon,
  AssignmentIcon,
  RadarIcon,
  RobotIcon,
  RootListIcon,
  ServerIcon,
  Setting1Icon,
  UploadIcon,
  SettingIcon,
  TaskIcon,
  UserCircleIcon,
} from 'tdesign-icons-vue-next';
import { shallowRef } from 'vue';
import type { RouteRecordRaw } from 'vue-router';

import { hasPerm } from '@/utils/auth';

import { LAYOUT } from '@/utils/route/constant';

export default [
  {
    path: '/monitor',
    component: LAYOUT,
    redirect: '/monitor/dashboard',
    name: 'monitor',
    meta: {
      title: { zh_CN: '主机监控', en_US: 'Monitor' },
      icon: shallowRef(DashboardIcon),
      orderNo: 1,
    },
    children: [
      {
        path: 'dashboard',
        name: 'Dashboard',
        component: () => import('@/pages/monitor/dashboard/index.vue'),
        meta: { title: { zh_CN: '仪表盘', en_US: 'Dashboard' }, perm: 'agent.view', icon: shallowRef(DashboardIcon) },
      },
      {
        path: 'agents',
        name: 'AgentList',
        component: () => import('@/pages/monitor/agents/index.vue'),
        meta: { title: { zh_CN: '主机列表', en_US: 'Agents'}, perm: 'agent.view', icon: shallowRef(ServerIcon) },
      },
      {
        // 菜单重组：自审计与管理迁入（可观测域归位）
        path: 'topology',
        name: 'Topology',
        component: () => import('@/pages/system/topology/index.vue'),
        meta: { title: { zh_CN: '网络拓扑', en_US: 'Topology'}, perm: 'system.topology', icon: shallowRef(CloudIcon) },
      },
      {
        // 告警中心已独立成组（/alerts，全局事件域 + system.alert 权限
        // 与主机监控的 agent.view 不同域）；旧链接重定向兼容（?query 透传）
        path: 'alerts',
        name: 'MonitorAlertsMoved',
        redirect: (to) => ({
          path: '/alerts/events',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '告警中心', en_US: 'Alerts' }, hidden: true },
      },
      {
        // 主机总览已并入主机详情页签；旧链接重定向兼容（?agent= 透传 + ?tab= 直达页签）
        path: 'overview',
        name: 'AgentOverview',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'overview' },
        }),
        meta: { title: { zh_CN: '主机总览', en_US: 'Overview' }, hidden: true },
      },
      {
        path: 'detail',
        name: 'AgentDetail',
        component: () => import('@/pages/monitor/detail/index.vue'),
        // 隐藏页（不进菜单）但守卫校验 perm：详情内的改IP/升级/卸载等动作
        // 由页面内 hasPerm 二次门控
        meta: { title: { zh_CN: '监控详情', en_US: 'Agent Detail' }, hidden: true, perm: 'agent.view' },
      },
      {
        // 硬件/网络已并入主机详情页签；旧链接重定向兼容（?agent= 透传 + ?tab= 直达页签）
        path: 'hardware',
        name: 'AgentHardware',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'hardware' },
        }),
        meta: { title: { zh_CN: '硬件信息', en_US: 'Hardware' }, hidden: true },
      },
      {
        path: 'network',
        name: 'AgentNetwork',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'network' },
        }),
        meta: { title: { zh_CN: '网络监控', en_US: 'Network' }, hidden: true },
      },
      {
        // 日志分析已并入主机详情页签
        path: 'logs',
        name: 'AgentLogs',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'logs' },
        }),
        meta: { title: { zh_CN: '日志分析', en_US: 'Logs' }, hidden: true },
      },
      {
        // 系统日志已并入主机详情页签
        path: 'syslog',
        name: 'AgentSysLog',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'syslog' },
        }),
        meta: { title: { zh_CN: '系统日志', en_US: 'Syslog' }, hidden: true },
      },
    ],
  },
  {
    // 告警中心（独立组）：告警事件 + 通知配置——告警域闭环
    // （事件处置 → 规则/渠道触达）。告警中心原在主机监控（可观测域归位的
    // 权宜），但它是 system.alert 全局权限 + 全事件域（离线/资源阈值/
    // SSH 爆破/流量/安全事件），非主机监控子集；通知配置原在系统管理，
    // 与告警事件同域。两页迁入本组，旧链接均留重定向桩
    path: '/alerts',
    component: LAYOUT,
    redirect: () => {
      // 有 system.alert 落告警事件；仅有通知权限则落通知配置
      return hasPerm('system.alert') ? '/alerts/events' : '/alerts/notify';
    },
    name: 'alert-center',
    meta: {
      title: { zh_CN: '告警中心', en_US: 'Alert Center' },
      icon: shallowRef(AlarmIcon),
      orderNo: 2,
    },
    children: [
      {
        // 告警事件（原 /monitor/alerts 告警中心页）：全事件域列表，
        // 筛选/标记解决，行点击进主机详情
        path: 'events',
        name: 'AlertEvents',
        component: () => import('@/pages/system/alerts/index.vue'),
        meta: { title: { zh_CN: '告警事件', en_US: 'Alert Events' }, perm: 'system.alert', icon: shallowRef(MailIcon) },
      },
      {
        // 通知配置（原 /system/notify）：通知渠道（邮件/Webhook）+
        // 告警规则（AI 分析配置在「系统设置」页维护）
        path: 'notify',
        name: 'NotifyConfig',
        component: () => import('@/pages/system/notify/index.vue'),
        meta: { title: { zh_CN: '通知配置', en_US: 'Notify' }, perm: 'system.notify', icon: shallowRef(NotificationIcon) },
      },
    ],
  },
  {
    // 运维中心：定时任务/批准管理（菜单重组自审计与管理迁入）；
    // 其余运维能力已并入主机详情功能视图，仅保留旧链接
    // （/ops/xxx?agent=）到详情页对应视图的跳转
    path: '/ops',
    component: LAYOUT,
    redirect: '/ops/tasks',
    name: 'ops',
    meta: {
      title: { zh_CN: '运维中心', en_US: 'Operations' },
      icon: shallowRef(ControlPlatformIcon),
      orderNo: 3,
    },
    children: [
      {
        // 菜单重组：自审计与管理迁入
        path: 'tasks',
        name: 'ScheduledTasks',
        component: () => import('@/pages/system/tasks/index.vue'),
        meta: {
          title: { zh_CN: '定时任务', en_US: 'Tasks'}, perm: 'system.task',
          icon: shallowRef(TaskIcon),
        },
      },
      {
        // 菜单重组：自审计与管理迁入
        path: 'approvals',
        name: 'Approvals',
        component: () => import('@/pages/system/approvals/index.vue'),
        meta: {
          title: { zh_CN: '批准管理', en_US: 'Approvals'}, perm: 'system.approval',
          icon: shallowRef(CheckCircleIcon),
        },
      },
      {
        path: 'terminal',
        name: 'AgentTerminal',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'terminal' },
        }),
        meta: { title: { zh_CN: '远程终端', en_US: 'Terminal' }, hidden: true },
      },
      {
        path: 'files',
        name: 'AgentFiles',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'files' },
        }),
        meta: { title: { zh_CN: '文件管理', en_US: 'Files' }, hidden: true },
      },
      {
        path: 'services',
        name: 'AgentServices',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'services' },
        }),
        meta: { title: { zh_CN: '系统服务', en_US: 'Services' }, hidden: true },
      },
      {
        path: 'packages',
        name: 'AgentPackages',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'packages' },
        }),
        meta: { title: { zh_CN: '软件包更新', en_US: 'Packages' }, hidden: true },
      },
      {
        path: 'docker',
        name: 'DockerManage',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'docker' },
        }),
        meta: { title: { zh_CN: 'Docker 管理', en_US: 'Docker' }, hidden: true },
      },
      {
        path: 'portfwd',
        name: 'PortForward',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'portfwd' },
        }),
        meta: { title: { zh_CN: '端口转发', en_US: 'Port Forward' }, hidden: true },
      },
      {
        path: 'sysusers',
        name: 'AgentSysUsers',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'sysusers' },
        }),
        meta: { title: { zh_CN: '系统账户', en_US: 'System Users' }, hidden: true },
      },
      {
        path: 'exec',
        name: 'AgentExec',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'exec' },
        }),
        meta: { title: { zh_CN: '命令执行', en_US: 'Exec' }, hidden: true },
      },
      {
        path: 'config',
        name: 'AgentConfig',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'config' },
        }),
        meta: { title: { zh_CN: '客户端配置', en_US: 'Config' }, hidden: true },
      },
    ],
  },
  {
    // 安全加固已全部并入主机详情功能视图；本组隐藏，
    // 仅保留旧链接（/hardening/xxx?agent=）到详情页对应视图的跳转
    path: '/hardening',
    component: LAYOUT,
    redirect: '/hardening/ctforge',
    name: 'hardening',
    meta: {
      title: { zh_CN: '安全加固', en_US: 'Hardening' },
      hidden: true,
    },
    children: [
      {
        path: 'ctforge',
        name: 'HardeningCtforge',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'intrusion' },
        }),
        meta: { title: { zh_CN: '入侵检测', en_US: 'Intrusion Detection' }, hidden: true },
      },
      {
        path: 'host-hardening',
        name: 'HardeningHost',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'hardening' },
        }),
        meta: { title: { zh_CN: '主机加固', en_US: 'Host Hardening' }, hidden: true },
      },
      {
        path: 'custom-scan',
        name: 'HardeningCustomScan',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'scan' },
        }),
        meta: { title: { zh_CN: '自定义扫描', en_US: 'Custom Scan' }, hidden: true },
      },
    ],
  },
  {
    // 安全中心：全局安全页（安全态势/合规基线/入侵检测）+ 登录/操作审计。
    // 原「审计与管理」其余菜单已按域迁出——告警 → 告警中心组（/alerts），
    // 拓扑 → 主机监控，定时任务/批准管理 → 运维中心，平台配置类 → 系统管理；
    // 旧链接全部保留重定向兼容
    path: '/security',
    component: LAYOUT,
    redirect: () => {
      // 有 agent.security 落安全态势；否则回退全员可见的登录审计
      return hasPerm('agent.security') ? '/security/posture' : '/security/loginaudit';
    },
    name: 'security',
    meta: {
      title: { zh_CN: '安全中心', en_US: 'Security Center' },
      icon: shallowRef(LockOnIcon),
      orderNo: 4,
    },
    children: [
      {
        // 安全态势：各主机最新安全审计聚合（通过/警告/失败、防火墙/SSH、
        // ctforged 状态、检查项跨主机分布），支持全量复检刷新缓存
        path: 'posture',
        name: 'SecurityPosture',
        component: () => import('@/pages/security/posture/index.vue'),
        meta: { title: { zh_CN: '安全态势', en_US: 'Security Posture' }, perm: 'agent.security', icon: shallowRef(LockOnIcon) },
      },
      {
        // 合规基线：检查项 × 主机 矩阵（与安全态势同源），
        // 支持全量复检与单机明细
        path: 'baseline',
        name: 'SecurityBaseline',
        component: () => import('@/pages/security/baseline/index.vue'),
        meta: { title: { zh_CN: '合规基线', en_US: 'Compliance Baseline' }, perm: 'agent.security', icon: shallowRef(CheckCircleIcon) },
      },
      {
        // 入侵检测（全局）：各主机 ctforged 守护状态板 +
        // 安全事件流（SSH 爆破/流量异常/客户端异常告警聚合）；
        // 单主机模块管理仍走主机详情 intrusion 视图
        path: 'intrusion',
        name: 'SecurityIntrusion',
        component: () => import('@/pages/security/intrusion/index.vue'),
        meta: { title: { zh_CN: '入侵检测', en_US: 'Intrusion Detection' }, perm: 'agent.view', icon: shallowRef(RadarIcon) },
      },
      {
        // 登录审计：全员可见（无 perm/roles 限制）——管理员看全局，
        // 普通用户服务端强制只返回本人的登录/登出记录
        path: 'loginaudit',
        name: 'LoginAudit',
        component: () => import('@/pages/system/loginaudit/index.vue'),
        meta: {
          title: { zh_CN: '登录审计', en_US: 'Login Audit'},
          icon: shallowRef(LockOnIcon),
        },
      },
      {
        path: 'auditlog',
        name: 'AuditLog',
        component: () => import('@/pages/system/auditlog/index.vue'),
        meta: {
          title: { zh_CN: '操作审计', en_US: 'Audit Log'}, perm: 'system.audit',
          icon: shallowRef(FileIcon),
        },
      },
      {
        // 安全审计已并入主机详情功能视图；仅保留旧链接跳转
        path: 'audit',
        name: 'SecurityAudit',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, view: 'security' },
        }),
        meta: { title: { zh_CN: '安全审计', en_US: 'Audit' }, hidden: true },
      },
      {
        // 告警中心已独立成组（现 /alerts/events）；本桩为原「审计与管理」
        // 时代的老链接（?query 透传，含两级跳转链 /monitor/alerts 桩）
        path: 'alerts',
        name: 'AlertsMoved',
        redirect: (to) => ({
          path: '/alerts/events',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '告警中心', en_US: 'Alerts' }, hidden: true },
      },
      {
        // 定时任务已迁至运维中心（/ops/tasks）；旧链接重定向兼容（?query 透传）
        path: 'tasks',
        name: 'ScheduledTasksMoved',
        redirect: (to) => ({
          path: '/ops/tasks',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '定时任务', en_US: 'Tasks' }, hidden: true },
      },
      {
        // 统计视图已由全局仪表盘取代（总览卡/告警/平均资源/Top5 全覆盖）；
        // 旧链接重定向兼容（?query 透传）
        path: 'stats',
        name: 'Stats',
        redirect: (to) => ({
          path: '/monitor/dashboard',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '统计视图', en_US: 'Stats' }, hidden: true },
      },
      {
        // 网络拓扑已迁至主机监控（/monitor/topology）；旧链接重定向兼容（?query 透传）
        path: 'topology',
        name: 'TopologyMoved',
        redirect: (to) => ({
          path: '/monitor/topology',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '网络拓扑', en_US: 'Topology' }, hidden: true },
      },
      {
        // 批准管理已迁至运维中心（/ops/approvals）；旧链接重定向兼容（?query 透传）
        path: 'approvals',
        name: 'ApprovalsMoved',
        redirect: (to) => ({
          path: '/ops/approvals',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '批准管理', en_US: 'Approvals' }, hidden: true },
      },
      {
        // 系统设置已迁至系统管理（/system/settings）；旧链接重定向兼容（?query 透传）
        path: 'settings',
        name: 'SystemSettingsMoved',
        redirect: (to) => ({
          path: '/system/settings',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '系统设置', en_US: 'Settings' }, hidden: true },
      },
      {
        // RBAC 已并入账户管理（/system/accounts）：老链接按原页签重定向，?tab= 透传
        path: 'rbac',
        name: 'RbacManage',
        redirect: (to) => ({
          path: '/system/accounts',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: 'RBAC 权限', en_US: 'RBAC' }, hidden: true },
      },
      {
        // 资产管理已迁至系统管理（/system/cmdb）；旧链接重定向兼容（?query 透传）
        path: 'cmdb',
        name: 'CmdbManageMoved',
        redirect: (to) => ({
          path: '/system/cmdb',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '资产管理', en_US: 'CMDB' }, hidden: true },
      },
      {
        // 版本管理已迁至系统管理（/system/versions）；旧链接重定向兼容（?query 透传）
        path: 'versions',
        name: 'VersionManageMoved',
        redirect: (to) => ({
          path: '/system/versions',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '版本管理', en_US: 'Versions' }, hidden: true },
      },
      {
        // 通知配置已迁至告警中心（现 /alerts/notify）；本桩为原「审计与管理」
        // 时代的老链接（?query 透传）
        path: 'notify',
        name: 'NotifyConfigMoved',
        redirect: (to) => ({
          path: '/alerts/notify',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '通知配置', en_US: 'Notify' }, hidden: true },
      },
      {
        // 账户管理已迁至系统管理（/system/accounts）；旧链接重定向兼容（?tab= 透传）
        path: 'accounts',
        name: 'AccountManageMoved',
        redirect: (to) => ({
          path: '/system/accounts',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '账户管理', en_US: 'Accounts' }, hidden: true },
      },
    ],
  },
  {
    // AI 安全（新组）：LLM 对全局安全数据做叙事研判。
    // 首个功能：威胁研判——近 24h 安全异常告警 + 各主机审计摘要 → 攻击
    // 叙事/风险评级/处置建议（服务端 /api/ai/threat，system.ai 权限）
    path: '/aisec',
    component: LAYOUT,
    redirect: '/aisec/threat',
    name: 'ai-security',
    meta: {
      title: { zh_CN: 'AI 安全', en_US: 'AI Security' },
      icon: shallowRef(RobotIcon),
      orderNo: 5,
    },
    children: [
      {
        path: 'threat',
        name: 'AIThreat',
        component: () => import('@/pages/ai/threat/index.vue'),
        meta: { title: { zh_CN: 'AI 威胁研判', en_US: 'AI Threat Analysis' }, perm: 'system.ai', icon: shallowRef(RobotIcon) },
      },
    ],
  },
  {
    // AI 运营（新组）：LLM 对平台运行数据做叙事化运营输出。
    // 首个功能：值班摘要——近 24h 主机/上下线/告警/定时任务 → 交接
    // 日报（服务端 /api/ai/duty，system.ai 权限）
    path: '/aiops',
    component: LAYOUT,
    redirect: '/aiops/duty',
    name: 'ai-ops',
    meta: {
      title: { zh_CN: 'AI 运营', en_US: 'AI Ops' },
      icon: shallowRef(AssignmentIcon),
      orderNo: 6,
    },
    children: [
      {
        path: 'duty',
        name: 'AIDuty',
        component: () => import('@/pages/ai/duty/index.vue'),
        meta: { title: { zh_CN: '值班摘要', en_US: 'Duty Summary' }, perm: 'system.ai', icon: shallowRef(AssignmentIcon) },
      },
    ],
  },
  {
    // 系统管理（菜单重组自审计与管理迁入）：身份/资产/平台配置
    path: '/system',
    component: LAYOUT,
    redirect: '/system/accounts',
    name: 'system',
    meta: {
      title: { zh_CN: '系统管理', en_US: 'System' },
      icon: shallowRef(Setting1Icon),
      orderNo: 7,
    },
    children: [
      {
        // 账户管理（system.accounts）：账户 CRUD + 修改密码/禁用/删除。
        // RBAC 已并入：用户组/组织架构/主机分组/授权为页签（system.group 任一即可进入，
        // 页签按权限点显隐——账户/授权需 system.accounts，其余需 system.group）
        path: 'accounts',
        name: 'AccountManage',
        component: () => import('@/pages/system/accounts/index.vue'),
        meta: {
          title: { zh_CN: '账户管理', en_US: 'Accounts'}, perm: ['system.accounts', 'system.group'],
          icon: shallowRef(UserCircleIcon),
        },
      },
      {
        path: 'cmdb',
        name: 'CmdbManage',
        component: () => import('@/pages/system/cmdb/index.vue'),
        meta: {
          title: { zh_CN: '资产管理', en_US: 'CMDB'}, perm: 'agent.view',
          icon: shallowRef(RootListIcon),
        },
      },
      {
        path: 'versions',
        name: 'VersionManage',
        component: () => import('@/pages/system/versions/index.vue'),
        meta: {
          title: { zh_CN: '版本管理', en_US: 'Versions'}, perm: 'system.deploy',
          icon: shallowRef(UploadIcon),
        },
      },
      {
        // 宕机知识库（crash patterns）：内置+自定义崩溃模式管理，
        // 主机详情「宕机分析」的堆栈匹配数据源
        path: 'crashkb',
        name: 'CrashKB',
        component: () => import('@/pages/system/crashkb/index.vue'),
        meta: {
          title: { zh_CN: '宕机知识库', en_US: 'Crash KB'}, perm: 'agent.syslog',
          icon: shallowRef(AlarmIcon),
        },
      },
      {
        // 通知配置已迁至告警中心（/alerts/notify）；旧链接重定向兼容（?query 透传）
        path: 'notify',
        name: 'SystemNotifyMoved',
        redirect: (to) => ({
          path: '/alerts/notify',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: '通知配置', en_US: 'Notify' }, hidden: true },
      },
      {
        path: 'settings',
        name: 'SystemSettings',
        component: () => import('@/pages/system/settings/index.vue'),
        meta: {
          title: { zh_CN: '系统设置', en_US: 'Settings'}, perm: 'system.all',
          icon: shallowRef(SettingIcon),
        },
      },
    ],
  },
] satisfies RouteRecordRaw[];
