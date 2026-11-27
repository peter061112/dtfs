# DTFS — 面向高强度 CI 与 Bazel 的分布式临时文件系统

**DTFS** 是采用 **Rust** 与 **Linux C 内核模块**（Linux 6.8+）构建的高性能分布式临时文件系统，面向高并发 CI/CD 构建、大规模 Monorepo 以及基于 S3 兼容对象存储的弹性计算节点。

> [English README](README.md) ·
> [快速上手与使用指南](docs/getting-started.md) ·
> [Lazy `user.sha256` 特性优化 Bazel 启动详解](docs/lazy-sha256-bazel-optimization.md) ·
> [系统架构说明](docs/architecture.md) ·
> [配置与参数参考](docs/configuration.md)

---

## 核心特性

1. **原生 Linux 6.8+ 内核客户端 (`dtfs.ko`) 与内核服务端 (`dtfs_srv.ko`)**
   - 基于二进制 [DTF1](kernel/WIRE.md) 协议实现 VFS 到 TCP 直通数据面，绕过 FUSE 用户态拷贝；
   - 支持内核页缓存写回缓冲、批量 RPC（`READ_BATCH` / `WRITE_BATCH` / `META_BATCH` / `LOOKUP_BATCH`）、本地盘只读缓存与挂载热预取。
2. **惰性 `user.sha256` 扩展属性（显著优化 Bazel 冷启动、消除频繁 SHA-256 重复计算）**
   - 直接对接 Bazel `startup --digest_function=SHA256 --unix_digest_hash_attribute_name=user.sha256`；
   - **默认按需惰性计算（`digest_xattr_eager=0`）**：写入普通构建中间产物零后台哈希开销；仅在首次 `getxattr("user.sha256")` 时对 `<= 2 GiB` 的静默文件有界计算 32 字节原始 SHA-256，写回服务端并保留 `ctime`/`mtime`；
   - **服务端权威失效 + 乐观内容代次前置条件 (`DTFS_CAP_DIGEST_VER`)**：任何写/截断/重命名覆盖/Clone 操作在服务端 ack 前原子删除旧属性，并发写入通过内容代次拒绝陈旧摘要回填，彻底杜绝构建缓存污染；
   - **实测效果**（`8x codex`，83,680 文件 / 853.8 MB，Bazel 9.3.2 冷挂载）：
     - 文件内容网络读取量从 `879.87 MB` 降至 **`23.50 MB`（减少 `97.33%`）**，客户端页读请求从 `204,473` 次降至 **`9` 次**；
     - 单命令冷启动总耗时较无属性 DTFS 加速 **`1.259x`（`-20.57%`）**，并反超本地 NVMe `ext4` 冷盘基线 **`1.395x`（纯摘要阶段加速 `1.495x` / `-33.11%`）**；
     - 单次 Bazel JVM 冷启动节省 **`3.85–4.10 CPU-s`**，首次冷惰性生成（`lazy_seed`）零耗时劣化。
3. **用户态 FUSE3 兜底 (`dtfs-fuse`)**
   - 基于 `libfuse3`，提供 `compatible`、`isolated-cache`、`isolated-writeback` 三档缓存策略。
4. **S3 / 多桶分片持久化、CoW 克隆与快照**
   - 支持分段压缩 Checkpoint、内容寻址去重、目录 CoW 克隆与持久化快照。
5. **Kubernetes CSI 驱动与 Operator (`dtfs-csi`, `dtfs-csi-operator`)**
   - 完整实现 CSI v1.9 卷生命周期、快照、克隆与声明式清单渲染。
6. **纯 Starlark Bazel 9.3.2 构建体系**
   - 通过 `MODULE.bazel` 扩展自动拉取并校验固定版本 Rust `1.95.0` 与全部 `Cargo.lock` 依赖，无需手写前置准备脚本；支持通过本地未提交的 `--downloader_config` 重写到任意私有镜像源。

---

## 快速通过 Bazel 构建

```bash
# 安装宿主机编译依赖（Ubuntu 24.04）
sudo apt-get update && sudo apt-get install -y \
  pkg-config libfuse3-dev libzstd-dev libssl-dev \
  gcc-13 make python3 linux-headers-$(uname -r)

# 构建全部 Rust 组件、内核模块 (dtfs.ko / dtfs_srv.ko) 与基准工具
bazel build //...

# 运行 C 单元测试（含 digest_xattr 契约测试）与 Rust 单元测试
bazel test //...
```

详细使用方式与特性原理解析请阅读：
- [docs/getting-started.md](docs/getting-started.md)
- [docs/lazy-sha256-bazel-optimization.md](docs/lazy-sha256-bazel-optimization.md)
- [docs/architecture.md](docs/architecture.md)
- [docs/configuration.md](docs/configuration.md)
