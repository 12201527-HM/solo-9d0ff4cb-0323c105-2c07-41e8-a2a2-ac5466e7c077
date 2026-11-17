# 事故诊断包断点续传与脱敏副本服务

值班工程师接收事故诊断包的上传网页：网络断开可续传，交接时只能下载校验通过的完整文件；
已发布的原包可在网页上一键生成**仅含脱敏日志**的新包，交给外部协助人员。

## 功能

- 浏览器创建任务时提交 **文件大小 + SHA-256**，按 **1 MiB** 分块上传
- 重开页面可查看各任务 **已收/缺失分块** 并补齐（断点续传）
- 相同分块同内容重传 **幂等去重**；异内容 **拒绝并保留原块**（409）
- 提交完成时服务端核对 **分块齐全、总大小、整体 SHA-256**，通过才发布下载
- 缺块可补传；摘要不符 **拒绝发布** 并提示重新创建任务
- 多进程并发上传/提交、磁盘写失败、进程重启均不会发布残缺文件或产生两份成品
- 已发布的包重启后仍可下载

### 脱敏副本（对外交接）

对已发布的原包生成新 ZIP：

- **仅收集 `.jsonl` 条目**，逐行解析 JSON；其余附件（含目录条目）不进入新包
- 任意层级键名不区分大小写为 `token` / `password` / `authorization` 的值统一替换为
  `[REDACTED]`（嵌套 dict 与 list 内同样生效，仅精确键名匹配）
- 核验与读取针对**同一个已打开的文件描述符**：先核对登记的大小与 SHA-256，再从同一
  描述符解压，杜绝路径上的 TOCTOU 替换
- 遇到以下情况**拒绝生成（422）且不留下任何可下载副本**：
  - 重复条目名、越界路径（绝对路径、盘符、`..` 逃逸）
  - 加密条目、不支持的压缩方式、损坏的 ZIP
  - 坏日志（空行允许，其余每行必须是合法 JSON）
  - `.jsonl` 累计解压量超过 **32 MiB**（输出脱敏字节同受该预算约束）
- 原包登记值与磁盘不符（大小/SHA-256）返回 409，拒绝处理
- 两个服务进程并发处理同一原包：per-task `flock` + 数据库唯一约束，只保留**一份**
  已登记的完整副本；重复请求幂等返回同一结果
- 写盘失败（500）或进程重启后任务可重试；原包下载始终不受影响

## 快速开始

### Docker Compose

```bash
docker compose up --build
# 打开 http://localhost:8000
```

容器内以 `--workers 2` 运行两个服务进程，共享挂载卷中的 SQLite 与数据目录。

### 本地开发

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
DATA_DIR=data .venv/bin/uvicorn app.main:app --port 8000
# 打开 http://localhost:8000
```

## API

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/tasks` | 创建任务 `{filename, size, sha256}`，返回 `task_id` 与分块参数 |
| GET | `/api/tasks` | 任务列表（状态、已收分块数、脱敏任务摘要） |
| GET | `/api/tasks/{id}` | 任务详情：`received_chunks` / `missing_chunks` / `state` / `redaction` |
| PUT | `/api/tasks/{id}/chunks/{i}` | 上传第 i 块（1 MiB，最后一块按实际大小）。同内容重传返回 `deduplicated:true`；异内容 409 |
| POST | `/api/tasks/{id}/finalize` | 核对分块+大小+摘要，通过则发布；缺块返回 409+`missing_chunks`；摘要不符标记 `failed` |
| GET | `/api/tasks/{id}/download` | 下载已发布的原包（未发布返回 409） |
| POST | `/api/tasks/{id}/redact` | 基于已发布原包生成脱敏副本；已完成则幂等返回；内容拒绝 422、原包核验失败 409、写盘失败 500 |
| GET | `/api/tasks/{id}/redact` | 查询脱敏任务状态与结果元数据（大小/SHA-256/条目数） |
| GET | `/api/tasks/{id}/redacted/download` | 下载脱敏副本（仅 `ready` 可下载，文件名 `<原名>-redacted.zip`） |

任务状态机：`uploading` → `published`（终态）/ `failed`（终态，摘要不符）。

脱敏任务状态机：`processing` → `ready`（终态，可下载）/ `failed`（可重试，含
`interrupted`、`disk_write_failed`、`bad_log`、`unsafe_path`、`duplicate_entry`、
`encrypted_entry`、`size_limit`、`bad_zip` 等原因）。

## 一致性设计

- **分块幂等**：`(task_id, chunk_index)` 主键。先写临时文件 → INSERT 抢主键 → 赢者原子改名落盘；撞主键则比对内容哈希，相同去重、不同 409 保留原块。
- **发布原子性**：成品先在临时目录完整拼装并 fsync，**校验通过后**才 `os.replace` 原子改名到 published 路径；任何时刻 published 路径要么不存在、要么是完整成品。
- **多进程互斥**：finalize 与 redact 共用 per-task `flock` 串行化；SQLite WAL + busy_timeout 处理并发写。两个进程同时提交或同时脱敏，只会有一个完成校验-改名-置态，另一个读到终态直接返回。
- **脱敏同文件核验**：`open` 后对同一描述符做大小/SHA-256 校验并复核 `fstat`，随后从该描述符解压；路径被替换也不会读到另一个文件。
- **脱敏无半成品**：转换完全在内存中完成，成功后才写临时文件 → fsync → 原子改名到 `redacted/`，再置 `ready`；任何拒绝路径都不触碰成品路径。启动时清理无 `ready` 记录的孤儿文件。
- **崩溃恢复**：状态全在 SQLite（synchronous=FULL）与磁盘。重启后已收分块保留；`processing` 的脱敏任务回置为可重试的 `failed(interrupted)`，已 `ready` 的副本继续可下载；DB 有记录但文件丢失的块在 finalize 时被发现并允许补传。
- **磁盘写失败**：改名失败即回滚 DB 记录并返回 500，任务保持可重试，不会产生半成品。

## 测试

```bash
.venv/bin/python -m pytest tests/ -v
```

- `tests/test_app.py`（14 项）：完整流程、续传、幂等去重、异内容拒绝、缺块补传、摘要拒绝、磁盘失败注入（chunk 上传 / finalize 两条路径）、重启恢复、空文件、参数校验。
- `tests/test_redact.py`（22 项）：嵌套/大小写脱敏语义、非 `.jsonl` 排除、正常流程、
  重复条目、越界路径（含盘符）、加密条目、坏日志、坏 ZIP、真实 32 MiB 累计上限及边界、
  原包大小/SHA 不符、并发单副本、幂等、写盘失败可重试、重启清理孤儿、空归档。
- `tests/test_live.py`（6 项）：两个 uvicorn 进程并发上传/并发提交同一任务、kill -9 后重启续传、已发布包重启后可下载、跨进程同块并发去重；跨进程并发脱敏只产一份副本、坏包拒绝后重启仍可重试且无副本、脱敏成品重启后可下载。

## 数据布局（`DATA_DIR`）

```
uploader.db          SQLite（WAL，含 tasks / chunks / redaction_jobs 三张表）
chunks/<task>/       已收分块
published/<task>     校验通过后的原包（原子改名出现）
redacted/<task>      脱敏副本（仅 redaction_jobs.state='ready' 时存在）
tmp/                 临时文件（启动时清理超过 1 小时的残留）
locks/               per-task flock 文件（finalize 与 redact 共用）
```
