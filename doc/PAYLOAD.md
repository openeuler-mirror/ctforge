# CTForge Payload 模块研发契约

> 面向 payload-ebpf 模块贡献者的硬性契约与设计形状。整体架构见
> [研发文档](README.md)，运维使用见[使用手册](USAGE.md)。
> 最后更新：2026-12-26（37 个模块内核态源码全量普查完成后沉淀）。

## 1. 模块结构

每个模块位于 `src/agent/payload-ebpf/<name>/`：

| 部分 | 职责 |
|------|------|
| `<name>_kern.c` | eBPF 内核态钩子，由 clang `-target bpf` 编译为模块 `.so` |
| `<name>_user.c` | 用户态 CLI：解析 argv、读写 BPF maps、输出 JSON |
| meta JSON | `_user.c` 内 `static const char <name>_meta_json[]`（`META-BEGIN/END` 标记之间），描述 cmds/forms/fix 契约；生成器不在树内，**JSON 字符串即唯一事实源，直接编辑字符串本身** |

## 2. 统计守恒契约

上报统计的模块在 stats map 中维护三元组，user 侧 dump 原样透出，必须始终满足：

```
attempts == blocked + allowed
```

派生四条硬规则（违反任何一条都会让 dump 对不上账）：

1. **ret 守卫在前，计数其后；计数之后不得无结果早退。**
   `fmod_ret` 钩子必须先 `if (ret != 0) return ret;` 透传上游 LSM
   决策；ATTEMPT 计数之后通往任何 `return` 的路径都必须先落到
   BLOCK/ALLOW 终标签，否则该次尝试被孤儿化。
2. **执法范围外的事件完全不计。** 未命中裁决对象的事件不进任何
   计数器：非 INET 连接（bannetconnect）、未标注文件 open（biba、
   blp）、系统 uid 分配（limitmem）、非设备 mknod（limitmknod）、
   匿名映射（antimmap）、非 MAY_WRITE 权限（banwrite）。
   计成 allowed 会持续灌爆三元组。
3. **无 attempt 不计结果。** 只计 ALLOW 不计 ATTEMPT 同样破坏守恒：
   每个被计结果都要有一个已计尝试作为分母。
4. **豁免检查放在计数之前。** 豁免（limitmem 的系统 uid、banwrite
   预留的用户豁免位）属于执法范围外，必须在 ATTEMPT 之前返回，
   保证未来补全豁免逻辑时无法孤儿化尝试。

审计族（auditfile/auditproc/auditnet/auditpriv）不使用 BLOCK：事件经
ringbuf 上报，`DROPPED_EVENTS` 计数使丢弃可观测；limitmem 的拒绝事件
同理使用 `DROPPED`。

## 3. 数值解析规范

user 侧 argv 数值一律 `strtol`/`strtoul` 全串校验：

- 必须提供 `endptr`；`endptr == argv[i]`（空串/非数字）拒绝；
- `*endptr != '\0'`（尾随垃圾）拒绝；
- 域检查在转型之前：先验证取值区间，再 `(u32)val`，防负数回绕成
  巨大无符号值；
- 禁止 `atoi(argv[...])`（无任何校验能力）。

## 4. 钩子设计形状

| 形状 | 说明 | 范例 |
|------|------|------|
| A 守卫前置 | ret 守卫最前，NULL/范围检查其后，计数在裁决对象确认后 | banumount、forkbomb |
| B 计数前置＋早退计 ALLOW | ATTEMPT 在最前，disabled/守卫/NULL 各早退路径计 ALLOW 后 `return ret` | bantmpfsexec |
| B-full 逐包终标签 | 每包计 ATTEMPT，必达 allow/block 终标签恰一次（TC/XDP） | firewalld、antidnstun |
| judged-only | 只有裁决对象（INET 连接、已标注文件、配额内用户）才计数 | bannetconnect、antiko、limitmem、biba、blp |
| 纯审计事件型 | 无 BLOCK；事件计数＋丢弃计数 | auditfile、auditproc、auditnet、auditpriv |
| no-op 过滤 | 仅真实状态转变计事件，no-op 不计 | auditpriv |

各形状内部允许差异，但都必须满足第 2 节守恒契约。

## 5. 其他在树约定

- **目标以 tgid 标识**：`BPF_CORE_READ(task, tgid)`；不读 `pid`
  （线程 id，会把目标进程错标成线程）。
- **文件身份用 `(dev, ino)` 二元组**：64 位防 XFS 大 inode 截断，
  含 dev 防跨设备同 inode 碰撞。
- **ringbuf 保留页未清零**：`bpf_snprintf` 返回负值时必须
  `bpf_ringbuf_discard`，否则消费者会读到陈旧页字节。
- **CO-RE 读取**：内核结构字段一律 `BPF_CORE_READ`；裸解引用会把
  偏移烘焙进指令、失去跨内核版本可移植性（bantmpfsexec 等处注释
  有完整论证）。
- **fmod_ret 的 ret 透传**：钩子要么返回自身裁决（-EPERM），要么
  原样 `return ret`，不得吞掉或改写上游 LSM 决策。
