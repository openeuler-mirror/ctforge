# ============================================================
# CTForge 组件统一构建环境（openEuler 24.03 LTS-SP1）
# ============================================================
# 用途（在仓库根目录执行）：
#   docker build -f src/agent/Dockerfile -t ctforge/agent-builder:latest .
#
# 两个阶段：
#   buildenv  工具链 + 全量源码 + 构建（可交互使用：
#             docker build --target buildenv -t ctforge/buildenv:latest .
#             docker run --rm -it -v $PWD:/repo -w /repo/src/agent ctforge/buildenv:latest bash）
#   artifacts 仅产物（/out），供服务端镜像
#             src/server/Dockerfile 以 COPY --from=ctforge/agent-builder:latest 消费
#
# 为什么 openEuler（glibc）而不是 alpine（musl 静态）：
#   1. payload_ebpf 后端用 dlopen(memfd) 加载 light-skeleton loader blob，
#      musl 静态二进制不支持 dlopen（实测 "Dynamic loading not supported"）；
#      glibc 动态链接是 feature 树原形态，dlopen 天然可用
#   2. openEuler 24.03 自带 elfutils/json-c/libuv 等 CTyunOS 同源依赖，
#      与目标主机（CTyunOS/openEuler 系）运行库天然配套
#   3. OpenSSL 3.0.12 下 ctforge-signer 尾签名/hornet SM3 构建验证通过
#      （宿主机 OpenSSL 3.0.13 存在 empty CMS 输出问题，此处未复现）
#
# 产物（artifacts 阶段 /out 下）：
#   bin/ctforged        合体二进制（eBPF daemon + 内嵌 agent 线程，动态链接）
#   bin/ctforgectl      管理命令行
#   payload/*.so.xz     36 个已签名 eBPF payload 模块
# ============================================================

# ---------- 构建环境 ----------
FROM openeuler24:latest AS buildenv
# 基镜像 openeuler24:latest（openEuler 24.03 LTS-SP1，本地已备）；
# 公网等价标签：openeuler/openeuler:24.03-lts-sp1
# 预装：gcc/make/binutils/glibc-devel/kernel-headers/elfutils/json-c/xz/zlib/zstd
# 补装：clang（BPF 目标 + signer 编译）、bpftool（骨架生成）、各 -devel 头文件与 .so
RUN dnf install -y --setopt=install_weak_deps=False --nodocs \
        clang bpftool \
        elfutils-libelf-devel elfutils-devel \
        openssl-devel xz-devel libuv-devel json-c-devel \
        zlib-devel zstd-devel \
        binutils golang \
    && dnf clean all \
    && rm -rf /var/cache/dnf
# 工具链版本参考：clang 17.0.6 / bpftool 7.2.0 / make 4.4.1 / openssl 3.0.12 / go 1.21.4

# 源码拷入：镜像内布局与仓库完全一致（/repo/src/agent/... + /repo/certs/），
# 模块 Makefile 的 ../../../../certs 等相对路径按仓库语义解析，零特例
# 注：构建上下文为仓库根，.dockerignore 已屏蔽宿主机陈旧产物，容器内从头编译
WORKDIR /repo
COPY certs/                     ./certs/
COPY src/agent/libbpf/          ./src/agent/libbpf/
COPY src/agent/include/         ./src/agent/include/
COPY src/agent/common/          ./src/agent/common/
COPY src/agent/ctforged/        ./src/agent/ctforged/
COPY src/agent/ctforgectl/      ./src/agent/ctforgectl/
COPY src/agent/ctforge-signer/  ./src/agent/ctforge-signer/
COPY src/agent/payload-ebpf/    ./src/agent/payload-ebpf/
COPY src/agent/payload-elf/     ./src/agent/payload-elf/

# 全量构建链：
#   vendored libbpf 头 → /usr/include/bpf/（与 patched libbpf.a 同源配套）
#   libbpf.a → libctforge_common.a → ctforged（含 agent 18 模块）/ ctforgectl
#   ctforge-signer → payload 36 模块（vmlinux.h 取自构建机 BTF，CO-RE 运行时自适应）
#   payload install 阶段产出 *.so.xz（0400）到 /out/payload/
#   payload-elf（gosample）→ *.elf.xz（0400）到 /out/payload/
# ctforged/ctforgectl 为 glibc 动态链接（openEuler 无 -static 包且缺 libelf.a，
# 静态不可行；动态 dlopen 可用，目标机依赖由部署脚本负责就位）
# payload-kmod 需目标内核树（KDIR），不在本环境构建（如需：宿主 make -C src/agent/payload-kmod）
RUN set -eux; \
    mkdir -p /usr/include/bpf; \
    cp src/agent/libbpf/bpf/*.h /usr/include/bpf/; \
    make -C src/agent/libbpf libbpf.a -j"$(nproc)"; \
    make -C src/agent/common; \
    make -C src/agent/ctforge-signer; \
    make -C src/agent/ctforged; \
    make -C src/agent/ctforgectl; \
    make -C src/agent/payload-ebpf payload; \
    make -C src/agent/payload-ebpf install DESTDIR=/out; \
    make -C src/agent/payload-elf install DESTDIR=/out; \
    echo "== 产物验证 =="; \
    ls -la src/agent/ctforged/ctforged src/agent/ctforgectl/ctforgectl; \
    ls /out/usr/share/ctforge/payload/ | wc -l

# 统一收集产物到 /out（供下游镜像按路径取用）
RUN set -eux; \
    mkdir -p /out/bin /out/payload; \
    cp src/agent/ctforged/ctforged     /out/bin/ctforged; \
    cp src/agent/ctforgectl/ctforgectl /out/bin/ctforgectl; \
    mv /out/usr/share/ctforge/payload/*.so.xz /out/payload/; \
    mv /out/usr/share/ctforge/payload/*.elf.xz /out/payload/; \
    rm -rf /out/usr; \
    ls -la /out/bin; \
    ls /out/payload | wc -l

# 组件版本清单（versions.json）：构建期从源码头文件提取，
# 服务端据此提供 /api/versions（页面版本对比 / 过旧提示的基准）
RUN set -eux; \
    MAJ=$(sed -n 's/^#define CTFORGE_VERSION_MAJOR //p' src/agent/include/ctforge.h | tr -d ' \t'); \
    MIN=$(sed -n 's/^#define CTFORGE_VERSION_MINOR //p' src/agent/include/ctforge.h | tr -d ' \t'); \
    PAT=$(sed -n 's/^#define CTFORGE_VERSION_PATCH //p' src/agent/include/ctforge.h | tr -d ' \t'); \
    REL=$(sed -n 's/^#define CTFORGE_RELEASE "\(.*\)"/\1/p' src/agent/include/ctforge.h); \
    AGT=$(sed -n 's/^#define CTC_VERSION "\(.*\)"/\1/p' src/agent/ctforged/agent/ctforge.h); \
    printf '{"ctforged":"v%s.%s.%s-%s","agent":"%s"}\n' "$MAJ" "$MIN" "$PAT" "$REL" "$AGT" > /out/versions.json; \
    cat /out/versions.json

# 交互开发模式（docker run ... bash）：仓库挂载到 /repo 后即可 make
CMD ["/bin/bash"]

# ---------- 产物阶段（默认目标：仅产物，体量小） ----------
FROM scratch
COPY --from=buildenv /out/ /out/
