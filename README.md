# newc-patchd — 对抗校验的 initramfs 增量补丁 HTTP 服务

面向裸金属装机台，对多段拼接（未压缩段与 gzip 段混合）的 SVR4 newc（魔数
`070701`）initramfs 引导包做**流式对抗校验**与**增量补丁**。所有数据写入
持久卷，解析与下载的额外内存峰值不随包总长增长。

在字节流校验之上，服务还能按机型（内核 release）对 `lib/modules/<r>/` 下的
内核模块做 ELF/`.modinfo`/依赖核验，并在下载时按依赖闭包裁剪模块树。

## 内核模块核验与依赖裁剪（release 门）

### 何时触发

* 建包 `POST /packages?pkg=<id>&release=<r>`、补丁
  `POST /packages/<pkg>/patches?ticket=<t>&release=<r>`：带 `release` 时，
  新提交版本里 `lib/modules/<r>/` 下每个 `.ko` 与 `.ko.gz` 都必须通过核验，
  否则整单 422、临时 blob 回滚、原版号原数据不变、进程继续存活。不带
  `release` 的老接口行为完全不变（正文仍按不透明字节流处理）。
* 版本下载（含 `latest`）带 `release=<r>` 时**必须同时**带逗号分隔的
  `modules=<m1,m2>`；先核验钉选版本里该 release 的全部模块，再按依赖闭包
  裁剪导出。缺参、缺目标、违规模块一律 422。

### 核验内容（`app/elfmod.py`）

* ELF 头：魔数正确、`ELFCLASS64`、`ELFDATA2LSB`、版本为 current、
  `e_type == ET_REL`（可重定位目标）。
* 节表、节名表（`.shstrtab`）与每个节的 `sh_offset/sh_size` 全部落在文件
  范围内，杜绝越界截断；节名表索引与类型合法；扩展节编号（xindex）拒收。
* `.modinfo` 节唯一存在且无未终结记录；含**唯一** `name=`、**唯一**
  `vermagic=`，且 vermagic 的首个词严格等于 release；`depends=` 可多条，
  合并去重后依赖目标必须全部存在且无环（迭代 DFS，无递归深度风险）。
* `.ko.gz` 以固定缓冲流式解压到临时文件，受解压上限约束（炸弹防护），
  多 gzip 成员、损坏成员、提前终结分别报带偏移的 422；临时文件用后即删。
* 所有 ELF 访问都是 seek + 定长 read，校验额外内存不随模块大小增长；按
  blob 去重，硬链接同体的多个路径只验一次；两个不同 blob 声明同名模块
  报 `duplicate_module_name`。

错误统一 422，JSON 里带违规条目的归档相对路径 `path` 与原因 `error`，
解码/截断类错误另附字节 `offset`（gzip 为解压逻辑偏移）。

### 裁剪导出（`app/prune.py`）

下载仍走版本钉选与单段 newc 流式合成，`Content-Length` 精确预算；裁剪只
作用于内存中的浅拷贝清单，磁盘 blob 与已存清单永不改变。规则：

* `lib/modules/` 之外的条目原样保留；
* 其下只保留：闭包内模块（含硬链接别名路径）、这些模块与
  `lib/modules/<r>/modules.dep` 的父目录、以及相对路径
  `lib/modules/<r>/modules.dep`（存在时）；其余模块、`modules.alias`
  之类附属文件与软链全部裁掉；
* 被裁条目若为硬链接组载体，组内存活路径自动重选载体（末位成员），
  blob 正文不丢；输出仍是可解析、可再次建包的标准单段 newc；
* 响应头带 `X-Release` 与闭包模块名 `X-Modules`。

### 模块相关 422 原因

| reason | 触发条件 |
| --- | --- |
| `bad_elf_magic` / `not_elf64` / `not_little_endian` / `bad_elf_version` | ELF 标识非法 |
| `not_et_rel` / `bad_elf_header` / `missing_section_table` | 头类型或节表缺失 |
| `section_table_truncated` / `section_out_of_bounds` / `shstrtab_truncated` | 节表/节/节名表越界截断 |
| `bad_shstrndx` / `bad_shstrtab` / `section_name_out_of_bounds` | 节名表索引或节名非法 |
| `unsupported_section_indexing` / `bad_section_entry_size` | 不支持的节编号形式 |
| `modinfo_missing` / `modinfo_missing_name` / `modinfo_missing_vermagic` | 缺 .modinfo 或必备记录 |
| `duplicate_modinfo_name` / `duplicate_modinfo_vermagic` / `duplicate_modinfo_section` | 记录或节重复 |
| `modinfo_bad_record` / `modinfo_unterminated` / `modinfo_record_too_long` / `modinfo_decode_error` | .modinfo 编码/结构问题 |
| `vermagic_mismatch` | vermagic 首词不等于 release |
| `module_dependency_missing` / `module_dependency_cycle` | 依赖缺失或成环 |
| `duplicate_module_name` | 两个不同 blob 发布同名模块 |
| `module_gzip_decode_error` / `module_gzip_truncated` / `module_gzip_trailing_data` | .ko.gz 损坏/截断/多成员 |
| `module_decompression_limit_exceeded` / `module_too_large` | 解压炸弹或体积超限 |
| `missing_release` / `missing_modules` / `bad_release` / `module_target_missing` | 下载缺参、release 非法或目标不存在 |

## 设计要点

### 流式、定长缓冲、不随包长增长的内存

* 上传字节先落 `spool/`，再以固定大小缓冲（默认 64 KiB）逐段解析；文件正文
  通过 sink 直接哈希并搬运到内容寻址 blob，全程不在内存持有完整文件。
* 下载合成同样按 chunk 流式产出，`Content-Length` 预先精确计算。
* 实测：正文从 1 MiB 增长到 32 MiB，Python 侧额外内存峰值恒定在约 140 KiB。

### 严格的 newc 对齐约定（与 GNU cpio 一致）

* 头部固定 110 字节，13 个 8 位十六进制字段。
* 名字填充：`pad4(110 + namesize)`，`namesize` 含结尾 NUL。
* 正文填充：正文起点已 4 字节对齐，故为 `pad4(filesize)`。
* 段以 `TRAILER!!!` 结束并补齐到 512 字节块边界。

### 硬链接组语义

* 同一 inode 的成员必须 `nlink`、`mode`、`uid`、`gid` 一致，成员数等于
  `nlink`，否则整单拒收。
* **同组仅末项（按段内出现顺序的最后一个成员）允许带非零正文**；非末项带
  正文、或出现两个非零正文，一律报 `hardlink_inconsistent_body`。
* 全零正文的硬链组是合法的空文件组，末项自动成为空 blob 的载体。
* 补丁删除/替换带正文的载体路径时，同组留存路径仍保留原 blob，且组内
  自动重新选出一个载体；硬链正文不会因为删除某个路径而丢失。

### 整单拒收（all-or-nothing）

任何结构违规都抛出带**段序号（1 起）与字节偏移**的 `RejectError`，HTTP
返回 `422`，已写入的临时 blob 会回滚，原版号与原数据完全不变，进程继续存活。
覆盖的拒收原因：

| reason | 触发条件 |
| --- | --- |
| `bad_magic` | 段首魔数既非 `070701` 也非 gzip |
| `non_hex_header` | 头部字段不是 8 位十六进制 |
| `bad_alignment` / `bad_block_padding` | 4 字节或 512 字节对齐被破坏 |
| `truncated_body` / `truncated_segment` | 正文或段被截断 |
| `bad_trailer` | 缺少或非法 `TRAILER!!!` |
| `absolute_path` / `path_escapes_root` | 绝对路径、`..`、空路径段 |
| `decompression_limit_exceeded` | gzip 解压超过单段上限（解压炸弹） |
| `truncated_gzip_member` / `gzip_decode_error` | gzip 成员损坏 |
| `hardlink_inconsistent_body` | 硬链组非末项带正文 / 非零正文冲突 |
| `hardlink_group_incomplete` | 硬链成员数与 nlink 不符 |
| `duplicate_path` | 同段内路径重复 |
| `unsupported_entry_type` | 非常规文件/目录/软链/白out 的类型 |

### 幂等票据与版本

* 补丁必须带 `ticket`（查询参数 `ticket` 或请求头 `Idempotency-Key`）。
* 同单号 + 同字节摘要原样重交：返回原版本号，`replayed=true`，不产生新版本。
* 同单号 + 不同字节摘要（或不同 base 版本）：返回 `409 ticket_conflict`。
* 每次成功补丁版号严格 +1。

### 并发、版本钉选与退役

* 每包一把锁串行化补丁；并发补丁得到连续且不重复的版号。
* 下载某版本时对该版本加内存钉选（pin）；下载期间并发打补丁、退役旧版都不
  影响在途下载，逐文件与链接保持一致。
* 退役版本返回 `410`；其 blob 在无在途下载后由引用计数垃圾回收释放。
* 钉选计数不跨进程；重启后未退役版本从 SQLite + 清单 + blob 完整恢复，仍可
  下载且字节一致。

## HTTP API

| 方法与路径 | 说明 |
| --- | --- |
| `GET /health` | 健康检查 |
| `GET /packages` | 列出所有包 |
| `POST /packages?pkg=<id>[&ticket=<t>][&release=<r>]` | 上传基线，创建版本 1 |
| `GET /packages/<pkg>` | 包信息与全部版本 |
| `POST /packages/<pkg>/patches?ticket=<t>[&base_version=<n>][&release=<r>]` | 提交增量补丁 |
| `GET /packages/<pkg>/versions/<n>` | 流式下载指定版本的标准单段 newc |
| `GET /packages/<pkg>/versions/latest` | 下载当前 HEAD 版本 |
| `GET /packages/<pkg>/versions/<n>?release=<r>&modules=<m1,m2>` | 核验后按依赖闭包裁剪导出（`latest` 同样支持） |
| `DELETE /packages/<pkg>/versions/<n>` | 退役单个版本 |
| `DELETE /packages/<pkg>` | 退役整个包（其全部版本） |

补丁段中删除路径采用 overlay 风格白out：类型为字符设备且
`rdevmajor=rdevminor=0` 的条目表示删除同名路径（幂等，删除不存在的路径不报错）。

错误响应统一为 JSON：

```json
{"error": "bad_magic", "segment": 2, "offset": 512, "detail": "expected 070701 or gzip member, got 4e4f5045"}
```

## 持久卷布局

```
DATA_DIR/
├── meta.sqlite                 # 包、版本、票据、blob 引用计数
├── packages/<pkg>/
│   ├── blobs/<sha256>          # 内容寻址的文件正文
│   └── manifests/v<n>.json     # 该版本的有序条目清单
├── spool/                      # 上传临时文件，请求结束即清理
└── tmp/                        # 正文落 blob 前的临时文件
```

## 配置（环境变量）

| 变量 | 默认值 | 含义 |
| --- | --- | --- |
| `DATA_DIR` | `/data` | 持久卷挂载点 |
| `HOST` / `PORT` | `0.0.0.0` / `8080` | 监听地址 |
| `MAX_UPLOAD_BYTES` | `1073741824` | 单次上传硬上限 |
| `MAX_DECOMPRESSED_SEGMENT` | `268435456` | 单 gzip 段解压上限（防炸弹） |
| `MAX_SEGMENTS` | `4096` | 单包最大段数 |
| `MAX_ENTRIES` | `1000000` | 单包最大条目数 |
| `MAX_NAME_BYTES` / `MAX_TARGET_BYTES` | `4096` | 路径/软链目标上限 |
| `MAX_MODULE_BYTES` | `268435456` | 单个 `.ko` / `.ko.gz`（压缩态）体积上限 |
| `MAX_MODULE_DECOMPRESSED` | `268435456` | `.ko.gz` 解压后字节上限（防炸弹） |
| `IO_CHUNK` | `65536` | 流式 I/O 缓冲大小 |

## 本地运行与测试

```bash
# 运行服务（开发模式）
DATA_DIR=./data PORT=8080 python3 -m app.main

# 测试（仅标准库）
python3 -I -m unittest discover -s . -t . -v
```

## Docker Compose

```bash
docker compose up --build -d
curl -s http://localhost:8080/health
```

数据保存在命名卷 `newc-data`（挂载到容器内 `/data`）；容器以非 root 用户
`appuser` 运行，并带健康检查。容器入口在 `python -I` 隔离模式下显式把
`/srv` 加入 `sys.path` 再导入 `app.main`——隔离模式会忽略工作目录与所有
`PYTHON*` 变量，普通的 `python -I -m app.main` 无法定位包。
