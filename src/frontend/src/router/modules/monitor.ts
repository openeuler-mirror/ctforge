import {
  CheckCircleIcon,
  MailIcon,
  CloudIcon,
  DashboardIcon,
  FileIcon,
  LockOnIcon,
  NotificationIcon,
  RootListIcon,
  ServerIcon,
  UploadIcon,
  SettingIcon,
  TaskIcon,
  UserCircleIcon,
} from 'tdesign-icons-vue-next';
import { shallowRef } from 'vue';
import type { RouteRecordRaw } from 'vue-router';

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
    // 运维操作已全部并入主机详情功能视图；本组隐藏，
    // 仅保留旧链接（/ops/xxx?agent=）到详情页对应视图的跳转
    path: '/ops',
    component: LAYOUT,
    redirect: '/ops/terminal',
    name: 'ops',
    meta: {
      title: { zh_CN: '运维操作', en_US: 'Operations' },
      hidden: true,
    },
    children: [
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
    path: '/security',
    component: LAYOUT,
    redirect: '/security/audit',
    name: 'security',
    meta: {
      title: { zh_CN: '审计与管理', en_US: 'Audit & Management' },
      icon: shallowRef(LockOnIcon),
      orderNo: 4,
    },
    children: [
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
        path: 'alerts',
        name: 'Alerts',
        component: () => import('@/pages/system/alerts/index.vue'),
        meta: { title: { zh_CN: '告警中心', en_US: 'Alerts'}, perm: 'system.alert', icon: shallowRef(MailIcon) },
      },
      {
        path: 'tasks',
        name: 'ScheduledTasks',
        component: () => import('@/pages/system/tasks/index.vue'),
        meta: {
          title: { zh_CN: '定时任务', en_US: 'Tasks'}, perm: 'system.task',
          icon: shallowRef(TaskIcon),
        },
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
        path: 'topology',
        name: 'Topology',
        component: () => import('@/pages/system/topology/index.vue'),
        meta: { title: { zh_CN: '网络拓扑', en_US: 'Topology'}, perm: 'system.topology', icon: shallowRef(CloudIcon) },
      },
      {
        path: 'approvals',
        name: 'Approvals',
        component: () => import('@/pages/system/approvals/index.vue'),
        meta: {
          title: { zh_CN: '批准管理', en_US: 'Approvals'}, perm: 'system.approval',
          icon: shallowRef(CheckCircleIcon),
        },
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
      {
        // RBAC 已并入账户管理（/security/accounts）：老链接按原页签重定向，?tab= 透传
        path: 'rbac',
        name: 'RbacManage',
        redirect: (to) => ({
          path: '/security/accounts',
          query: { ...to.query },
        }),
        meta: { title: { zh_CN: 'RBAC 权限', en_US: 'RBAC' }, hidden: true },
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
        path: 'notify',
        name: 'NotifyConfig',
        component: () => import('@/pages/system/notify/index.vue'),
        meta: {
          title: { zh_CN: '通知配置', en_US: 'Notify'}, perm: 'system.notify',
          icon: shallowRef(NotificationIcon),
        },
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
    ],
  },
] satisfies RouteRecordRaw[];
