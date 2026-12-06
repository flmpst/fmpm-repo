# fmpm-repo v2

FMPM v2 静态远程仓库生成、签名与维护工具（纯 Go，零外部 `gpg`/`xz` 二进制依赖）。

## 核心特性
- **防 CDN 缓存撕裂**：包索引与 CNF 命令索引均按内容寻址写入 `by-hash/packages.<sha256前16位>.json.zst` 和 `by-hash/commands.<sha256前16位>.json.zst`，最后原子替换 `Release.json` 与 `Release.json.sig`。
- **单点 OpenPGP 链式信任**：内嵌 `github.com/ProtonMail/go-crypto/openpgp`，单签 `Release.json`，结合 `serial` 单调递增与 `expires_at` 防止重放与回滚攻击。
- **多压缩魔数头部读取**：扫描 `.flp` 时自动识别 `zstd` / `gzip` / `xz` / 无压缩 `tar`，仅读前两个条目（`.FLP/meta.json` + `.FLP/files.tsv`）即可提取全部元数据与 `/usr/bin/*` Command-Not-Found 映射。

## 快速使用

```bash
go build -o fmpm-repo ./cmd/fmpm-repo

# 生成仓库签名密钥
fmpm-repo keygen -pub repo-pub.asc -sec repo-sec.asc

# 初始化静态仓库
fmpm-repo init -channel rolling -repo core -arch x86_64 -key repo-sec.asc ./dist/rolling/core/x86_64

# 发布 .flp 包
fmpm-repo add -key repo-sec.asc ./dist/rolling/core/x86_64 ./zlib-1.3.1-1-x86_64.flp

# 校验整个仓库签名与全部哈希
fmpm-repo verify -pub repo-pub.asc ./dist/rolling/core/x86_64

# 清理旧版本（保留最近 3 个）及陈旧 by-hash 索引
fmpm-repo gc -keep 3 -key repo-sec.asc ./dist/rolling/core/x86_64
```
