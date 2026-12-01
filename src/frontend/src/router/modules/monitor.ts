import {
  AppIcon,
  CheckCircleIcon,
  MailIcon,
  SecuredIcon,
  ChartBarIcon,
  CloudIcon,
  CodeIcon,
  DashboardIcon,
  DesktopIcon,
  FileIcon,
  FolderOpenIcon,
  LinkIcon,
  LockOnIcon,
  NotificationIcon,
  RootListIcon,
  SearchIcon,
  ServerIcon,
  UploadIcon,
  SettingIcon,
  LayersIcon,
  TaskIcon,
  TerminalIcon,
  ToolsIcon,
  UsergroupIcon,
  UserCircleIcon,
  UserIcon,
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
        meta: { title: { zh_CN: '全局看板', en_US: 'Dashboard' }, perm: 'agent.view', icon: shallowRef(DashboardIcon) },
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
          query: { ...to.query, tab: 'overview' },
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
          query: { ...to.query, tab: 'hardware' },
        }),
        meta: { title: { zh_CN: '硬件信息', en_US: 'Hardware' }, hidden: true },
      },
      {
        path: 'network',
        name: 'AgentNetwork',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, tab: 'network' },
        }),
        meta: { title: { zh_CN: '网络监控', en_US: 'Network' }, hidden: true },
      },
      {
        // 日志分析已并入主机详情页签
        path: 'logs',
        name: 'AgentLogs',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, tab: 'logs' },
        }),
        meta: { title: { zh_CN: '日志分析', en_US: 'Logs' }, hidden: true },
      },
      {
        // 系统日志已并入主机详情页签
        path: 'syslog',
        name: 'AgentSysLog',
        redirect: (to) => ({
          path: '/monitor/detail',
          query: { ...to.query, tab: 'syslog' },
        }),
        meta: { title: { zh_CN: '系统日志', en_US: 'Syslog' }, hidden: true },
      },

      // ==== 运维操作拷贝（组件复用 /ops 同一页面；待 /ops 菜单下线后收敛于此） ====
      // 动线：选定主机 → 运维；路由挂主机监控组，与主机列表同组呈现
      {
        path: 'terminal',
        name: 'MonitorTerminal',
        component: () => import('@/pages/monitor/terminal/index.vue'),
        meta: { title: { zh_CN: '远程终端', en_US: 'Terminal' }, perm: 'agent.terminal', icon: shallowRef(TerminalIcon) },
      },
      {
        path: 'files',
        name: 'MonitorFiles',
        component: () => import('@/pages/monitor/files/index.vue'),
        meta: { title: { zh_CN: '文件管理', en_US: 'Files' }, perm: 'agent.file.view', icon: shallowRef(FolderOpenIcon) },
      },
      {
        path: 'services',
        name: 'MonitorServices',
        component: () => import('@/pages/monitor/services/index.vue'),
        meta: { title: { zh_CN: '系统服务', en_US: 'Services' }, perm: 'agent.service', icon: shallowRef(DesktopIcon) },
      },
      {
        path: 'packages',
        name: 'MonitorPackages',
        component: () => import('@/pages/monitor/packages/index.vue'),
        meta: { title: { zh_CN: '软件包更新', en_US: 'Packages' }, perm: 'agent.pkg', icon: shallowRef(AppIcon) },
      },
      {
        path: 'docker',
        name: 'MonitorDocker',
        component: () => import('@/pages/monitor/docker/index.vue'),
        meta: { title: { zh_CN: 'Docker 管理', en_US: 'Docker' }, perm: 'agent.view', icon: shallowRef(AppIcon) },
      },
      {
        path: 'portfwd',
        name: 'MonitorPortForward',
        component: () => import('@/pages/monitor/portfwd/index.vue'),
        meta: { title: { zh_CN: '端口转发', en_US: 'Port Forward' }, perm: 'agent.portfwd', icon: shallowRef(LinkIcon) },
      },
      {
        path: 'sysusers',
        name: 'MonitorSysUsers',
        component: () => import('@/pages/monitor/sysusers/index.vue'),
        meta: { title: { zh_CN: '系统账户', en_US: 'System Users' }, perm: 'agent.sysuser', icon: shallowRef(UserIcon) },
      },
      {
        path: 'exec',
        name: 'MonitorExec',
        component: () => import('@/pages/monitor/exec/index.vue'),
        meta: { title: { zh_CN: '命令执行', en_US: 'Exec' }, perm: 'agent.cmd.exec', icon: shallowRef(CodeIcon) },
      },
      {
        path: 'config',
        name: 'MonitorConfig',
        component: () => import('@/pages/monitor/config/index.vue'),
        meta: { title: { zh_CN: '客户端配置', en_US: 'Config' }, perm: 'agent.file.edit', icon: shallowRef(SettingIcon) },
      },
    ],
  },
  {
    path: '/ops',
    component: LAYOUT,
    redirect: '/ops/terminal',
    name: 'ops',
    meta: {
      title: { zh_CN: '运维操作', en_US: 'Operations' },
      icon: shallowRef(ToolsIcon),
      orderNo: 2,
    },
    children: [
      {
        path: 'terminal',
        name: 'AgentTerminal',
        component: () => import('@/pages/monitor/terminal/index.vue'),
        meta: { title: { zh_CN: '远程终端', en_US: 'Terminal'}, perm: 'agent.terminal', icon: shallowRef(TerminalIcon) },
      },
      {
        path: 'files',
        name: 'AgentFiles',
        component: () => import('@/pages/monitor/files/index.vue'),
        meta: { title: { zh_CN: '文件管理', en_US: 'Files'}, perm: 'agent.file.view', icon: shallowRef(FolderOpenIcon) },
      },
      {
        path: 'services',
        name: 'AgentServices',
        component: () => import('@/pages/monitor/services/index.vue'),
        meta: { title: { zh_CN: '系统服务', en_US: 'Services'}, perm: 'agent.service', icon: shallowRef(DesktopIcon) },
      },
      {
        path: 'packages',
        name: 'AgentPackages',
        component: () => import('@/pages/monitor/packages/index.vue'),
        meta: { title: { zh_CN: '软件包更新', en_US: 'Packages'}, perm: 'agent.pkg', icon: shallowRef(AppIcon) },
      },
      {
        path: 'docker',
        name: 'DockerManage',
        component: () => import('@/pages/monitor/docker/index.vue'),
        meta: { title: { zh_CN: 'Docker 管理', en_US: 'Docker'}, perm: 'agent.view', icon: shallowRef(AppIcon) },
      },
      {
        path: 'portfwd',
        name: 'PortForward',
        component: () => import('@/pages/monitor/portfwd/index.vue'),
        meta: { title: { zh_CN: '端口转发', en_US: 'Port Forward'}, perm: 'agent.portfwd', icon: shallowRef(LinkIcon) },
      },
      {
        path: 'sysusers',
        name: 'AgentSysUsers',
        component: () => import('@/pages/monitor/sysusers/index.vue'),
        meta: {
          // 授权驱动：agent.sysuser（L3）即可见，不再叠加角色限制
          title: { zh_CN: '系统账户', en_US: 'System Users'}, perm: 'agent.sysuser',
          icon: shallowRef(UserIcon),
        },
      },
      {
        path: 'exec',
        name: 'AgentExec',
        component: () => import('@/pages/monitor/exec/index.vue'),
        meta: { title: { zh_CN: '命令执行', en_US: 'Exec'}, perm: 'agent.cmd.exec', icon: shallowRef(CodeIcon) },
      },
      {
        path: 'config',
        name: 'AgentConfig',
        component: () => import('@/pages/monitor/config/index.vue'),
        meta: { title: { zh_CN: '客户端配置', en_US: 'Config'}, perm: 'agent.file.edit', icon: shallowRef(SettingIcon) },
      },
    ],
  },
  {
    path: '/hardening',
    component: LAYOUT,
    redirect: '/hardening/ctforge',
    name: 'hardening',
    meta: {
      title: { zh_CN: '安全加固', en_US: 'Hardening' },
      icon: shallowRef(SecuredIcon),
      orderNo: 3,
    },
    children: [
      {
        path: 'ctforge',
        name: 'HardeningCtforge',
        component: () => import('@/pages/monitor/ctforge/index.vue'),
        meta: { title: { zh_CN: '入侵检测', en_US: 'Intrusion Detection'}, perm: 'agent.view', icon: shallowRef(LayersIcon) },
      },
      {
        path: 'host-hardening',
        name: 'HardeningHost',
        component: () => import('@/pages/monitor/hardening/index.vue'),
        meta: { title: { zh_CN: '主机加固', en_US: 'Host Hardening'}, perm: 'agent.cmd.exec', icon: shallowRef(ToolsIcon) },
      },
      {
        path: 'custom-scan',
        name: 'HardeningCustomScan',
        component: () => import('@/pages/monitor/hardening/custom.vue'),
        meta: { title: { zh_CN: '自定义扫描', en_US: 'Custom Scan'}, perm: 'agent.cmd.exec', icon: shallowRef(SearchIcon) },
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
        path: 'audit',
        name: 'SecurityAudit',
        component: () => import('@/pages/monitor/security/index.vue'),
        meta: { title: { zh_CN: '安全审计', en_US: 'Audit'}, perm: 'agent.security', icon: shallowRef(SecuredIcon) },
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
        path: 'stats',
        name: 'Stats',
        component: () => import('@/pages/system/stats/index.vue'),
        meta: { title: { zh_CN: '统计视图', en_US: 'Stats'}, perm: 'system.stats', icon: shallowRef(ChartBarIcon) },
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
        path: 'rbac',
        name: 'RbacManage',
        component: () => import('@/pages/system/rbac/index.vue'),
        meta: {
          title: { zh_CN: 'RBAC 权限', en_US: 'RBAC'}, perm: 'system.group',
          icon: shallowRef(UsergroupIcon),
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
        // 账户管理（system.accounts）：账户 CRUD + 修改密码/禁用/删除
        path: 'accounts',
        name: 'AccountManage',
        component: () => import('@/pages/system/accounts/index.vue'),
        meta: {
          title: { zh_CN: '账户管理', en_US: 'Accounts'}, perm: 'system.accounts',
          icon: shallowRef(UserCircleIcon),
        },
      },
    ],
  },
] satisfies RouteRecordRaw[];
