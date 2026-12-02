# Provider-Agnostic 多进程协作与分层缓存架构方案（v2）

> **状态**：v2（已吸收深度代码评审的全部 P0 / P1 / P2 修正）  
> **目标版本**：`v0.2.0`（纯缓存库 `inventory/*.db` 升级 v2 时直接重建，零脏数据迁移成本）  
> **核心定位**：**CLI 一等公民（单二进制、零强制守护进程、即时 `Ctrl-C`）** + **跨网盘通用基建（Provider-Agnostic Infrastructure）** + **尊重各网盘原生协议特性** + **海量目录有界内存（`<= 64 MiB` RSS）**

---

## 1. 背景与收敛后的设计原则

在 `v0.1.1` 中，我们通过失效目录自愈 + `ProcessLock::acquire_blocking` 修复了 Google Drive 持久化目录缓存被外部删除毒化与多 CLI 并发竞态问题。进一步面向 **全网盘扩展**、**海量目录（10 万~百万级）** 和 **纯 CLI 并发用户体验** 审视后，明确必须解决以下真实痛点：

1. **阻塞式 `flock` 无法被 `Ctrl-C` 打断**：`spawn_blocking(file.lock())`（及 `FileTokenStore::lock_refresh` 的阻塞锁）占用 OS 阻塞线程且无法在 Future 取消时立即释放。
2. **冷启动全盘扫描误伤窄查询与流式预览**：当前 `GdriveBackend::list_with_options_impl` 在 `use_changes_feed = true` 且无 `change_token` 时，即使执行 `rship ls gdrive:records/2026/12/02` 或 `rship ls -R gdrive: | head -n 20`，也会触发全盘 `bootstrap_inventory`；且全量抓取与大批量增量同步（`all_changes` / `moved_in_dirs`）在内存中仍存在无界集合膨胀风险。
3. **持锁跨越长耗时同步 & `StateActor` 单线程阻塞**：`bootstrap_inventory` 清空现网表再分批写入，不仅需要外部文件锁防读到半成品，还会通过单线程 `StateActor` 阻塞同进程 `journal.db` 写提交。
4. **多 CLI 并发下的全网盘共性限流雪崩**：`xargs -P 8` 或外部调度器（如 `rust-srec`）并发拉起多个 `rship` 进程打同一网盘时，各自独立的内存限流器容易把远端打入长期 429。

### 关键架构原则（修正 v1 过度抽象后的共识）

- **通用的是“协作与存储基建”，而非把所有网盘强塞进同一张树表**：Google Drive（纯 ID 图 + 允许重名 + Shortcut）、OneDrive（Graph 原生 `O(1)` 路径直达 + `remoteItem` + `eTag`/`QuickXorHash`）与 Dropbox（删除事件无 `file_id`、无 `parent_id` 的扁平路径游标）协议模型本质不同，绝不能为了形式统一而让 OneDrive 退化为逐层列举，或强行把 Dropbox 塞进 `file_id/parent_id` 树表。
- **绝不引入“无游标校验的跨进程持久化目录提示”**：外部改名/移走目录（如 `mv current 2026-12-01 && mkdir current`）或 GDrive 移入回收站时，旧 `file_id` 依然返回 `200 OK`，被动 404 自愈无法拦截，会导致**静默写错目录 / 写入回收站**。跨进程持久化的目录缓存必须绑定增量游标校验；无游标时只信任单进程内 L0 真 LRU。
- **零强制守护进程，依赖 Rust Future Drop 天然取消**：无需向 `StorageBackend` / `OAuthProvider` 公开 trait 强塞 `&CancelFlag`，保持 SDK 共享实例与零 SQLite 轻量构建的简洁性。
- **正确性靠锁内重读与 SQLite 原子性，不做脆弱的无锁广播**：弃用 `FollowerReady` 无锁返回，等待者拿到锁后微秒级重读本地状态即可兼得“0 次多余请求”与“免疫 Leader 崩溃 / OAuth Refresh Token 轮转冲突”。

---

## 2. 网盘协议分类与最优策略矩阵

所有决策由 `Capabilities` 与各网盘原生协议特性驱动：

| 网盘协议家族 | 代表后端 | 原生寻址方式 | `mkdir` 跨进程策略 | 本地增量缓存模型 |
|---|---|---|---|---|
| **扁平对象存储** | S3 / GCS / Azure Blob | `O(1)` Key 直达 | 零锁（无真实目录） | 无 |
| **路径唯一协议/FS** | WebDAV / SFTP / Local | `O(1)` 路径直达 | 零锁（`405`/`EEXIST` 幂等收敛） | 无 |
| **路径游标型网盘** | Dropbox | `O(1)` 路径直达 | 零锁（`path/conflict/folder` 幂等收敛） | 未来若接入 `list_folder/continue`：独立 **扁平 `fold_path` 表**（原生支持无 ID 的 `DeletedMetadata` 与 `rev` 作为 `etag`） |
| **原生路径 + 增量型 ID 盘** | OneDrive / SharePoint | 保持 Graph 原生 `O(1)` 路径直达（`root:/path:`） | 零锁（`conflictBehavior=fail` + 409 收敛） | 绝不退化为逐段 `cached_tree`；未来若接 `/delta`，仅在无跨盘挂载 `remoteItem` 时作为全树扫描加速，保留 `eTag` / `quickXorHash` |
| **ID 图 + 允许重名盘** | Google Drive（及同类 ID 盘） | ID 图解析 + L0 真 LRU | 仅 `allows_duplicate_names == true` 且缓存未命中创建慢路径走异步互斥 | 单 `DeltaScope` 独立紧凑 SQLite Shard + Shadow Generation + Token CAS + 完整支持 Shortcut 双 ID 与 `"root"` 别名 |

---

## 3. 总体架构总览

```mermaid
flowchart TD
    CLI["CLI (全命令顶层 Ctrl-C select!) / SDK (RshipClient)"] --> COORD["1. 通用可取消异步锁原语<br/>InProcess keyed Mutex + try_acquire_once + Clock::sleep(5..50ms 抖动)<br/>锁内重读本地状态 · Future Drop 0ms 取消"]
    CLI --> LIST["2. 意图感知的遍历触发<br/>ListOptions::prefer_full_sync<br/>点操作 / ls / 窄前缀 → 零全盘扫描直连流式遍历"]
    CLI --> COOL["3. 跨进程共享 429 冷却（零 SQLite 耦合）<br/>state_dir/cooldowns/<scope>.json (<=30s)<br/>随机 Jitter 唤醒 + 本地 CUBIC 降速"]
    LIST --> CACHE["4. 按协议家族定制的元数据缓存层"]
    CACHE --> GD["ID 图网盘 (GDrive)<br/>单 Scope 独立紧凑 Shard · last_allocated_gen<br/>Shadow Generation + Token CAS · 流式有界内存 · L0 真 LRU"]
    CACHE --> OD["OneDrive / Dropbox<br/>保持原生 O(1) 路径直达<br/>未来按各自原生模型独立接入增量表"]
    COORD -. "OAuth2 仍锁 <token_file>.lock<br/>GDrive mkdir 慢路径按 prefix 互斥" .-> CACHE
```

---

## 4. 核心模块详细设计

### 模块 A：通用可取消异步文件锁（`AsyncProcessLock` / 统一 `OAuth` 与 `mkdir`）

彻底替换 `ProcessLock::acquire_blocking` 与 `FileTokenStore::lock_refresh` 中的不可取消阻塞等待，**不破坏 `StorageBackend` / `OAuthProvider` 公开签名**：

1. **新增真正零睡眠单次探测原语 `ProcessLock::try_acquire_once`**（[crates/rship-state/src/lock.rs](file:///D:/Develop/Personal/rship/crates/rship-state/src/lock.rs) 及 `rship-transport` 轻量共用逻辑）：
   - 现有 `try_acquire_file` 内部含 `MAX_BUSY_RETRIES = 4` 次 `std::thread::sleep`（约 29ms），不能直接用于异步轮询。
   - `try_acquire_once(path)` 只执行一次 `open` + `file.try_lock()` + 活文件身份校验，返回 `TryAcquireOutcome::{Acquired(ProcessLock), Busy}`：
     - Windows NTFS 下并发 `sweep_stale_locks` 引起的瞬态 delete-pending `PermissionDenied`（`ERROR_ACCESS_DENIED`）映射为 `Busy`，交由外层异步重试，绝不直接抛 I/O 错误。
     - 每次 `try_acquire_once` 放进 `spawn_blocking` 执行（微秒级返回，不长期占坑，且兼容 SDK `current_thread` runtime）。
2. **两级公平异步等待（无 `FollowerReady`、兼容 DST 虚拟时钟）**：
   - **第一级（进程内）**：按规范锁路径 keyed `tokio::sync::Mutex`（bounded weak-ref map）先在进程内排队，避免同进程多协程争抢 OS 锁。
   - **第二级（跨进程）**：循环调用 `try_acquire_once`，遇 `Busy` 则使用注入的 **`Clock::sleep`**（兼容 `VirtualClock` 确定性仿真测试）做 **`5ms ~ 50ms` 有界随机抖动轮询**（不指数放大到秒级，防止持续涌入的新 CLI 进程将早到者饿死至超时）。
   - **Future Drop 即时取消**：轮询点全在异步 `Clock::sleep` 上，外层任务（`TransferEngine` 的 `CancelFlag` 或 CLI 顶层 `tokio::signal::ctrl_c()`）Drop 该 Future 时在 `< 10ms` 内干净退出。
   - **去掉 `FollowerReady`，坚持“锁内微秒级重读”**：
     - 对 `OAuth2TokenManager`（继续锁在规范化的 `<token_file>.lock`，不迁去 `state_dir`，保证不同 `--state-dir` 或多别名共用同一 token 文件时互斥不退化，且无 `sqlite` 特性的轻量 SDK 构建同样受保护）：等待者拿到锁后在锁内重读 `FileTokenStore`，若前任已刷新/轮转则直接返回新 token 并释放锁（~50µs）；若前任崩溃或取消，下一位安全接力刷新，**彻底杜绝 Refresh Token 并发重放吊销**。
     - 对 `sync_changes`：同理，若需防惊群，锁内先看 SQLite `token` / `updated_at`，已被更新则直接复用，绝不无锁裸奔。
3. **CLI 全命令顶层信号取消 + 合规等待提示**：
   - 在 `rship-cli` 为 `ls`、`tree`、`size`、`stat`、`mkdir`、`check`、`delete` 等只读/管理子命令统一包裹顶层 `tokio::select!` 监听 `ctrl_c`（与现有 `transfer`/`bisync` 对齐）。
   - 若等待跨进程锁超过 `1.5s`，通过 `tracing::info!` / `EventSink` 上报等待状态；**严格禁止在 `--json-progress` 或 `--tui` 模式下直接向 `stderr` 打印散装纯文本**。

---

### 模块 B：冷启动控制与海量目录扩展（解决“一开始缓存整个 dir 吗”与百万目录）

#### 1. 一行根治冷启动全盘扫描：`ListOptions::prefer_full_sync`
- 现有 `mkdir`、`stat`、`copyto`、`moveto` 本身已不会触发 `bootstrap_inventory`；唯一触发点是 `list_with_options_impl`。
- 在 `rship_core::backend::ListOptions` 增加 `prefer_full_sync: bool`（默认 `false`）：
  - `rship ls`、`rship ls -R | head`、`rship tree`、窄子目录列举：`prefer_full_sync = false`。
    - 若本地**尚无**有效 `token`：直接走现有的 `stream_remote_dir_from_id` 流式远程遍历（`rship ls -R | head -n 20` 150ms 内即吐首屏，**0 次全盘扫描**）。
    - 若本地**已有**有效全量 `token`：只需执行 `O(Δ)` 增量同步后直出本地快照（百毫秒级）。
  - `rship sync`、`bisync`、`check`、`dedupe` 等全树/大子树比对引擎：置 `prefer_full_sync = true`，按 `metadata_cache` 策略决定是否建立全量镜像。
- 新增配置项 `metadata_cache = auto | sparse | full | off`（默认 `auto`，并在 [factory/mod.rs](file:///D:/Develop/Personal/rship/crates/rship/src/factory/mod.rs#L264-L295) 的 `target_needs_inventory` 中正确透传给 `crypt -> gdrive` 等嵌套叠加层）：
  - `auto`：`prefer_full_sync = true` 且未触发节点数熔断时启用全量增量镜像；其余走流式遍历 + 进程内 L0 LRU。
  - `sparse`：永不触发全盘 `bootstrap`，只做流式远程操作 + 进程内 L0 真 LRU（若后续可选开启跨进程稀疏加速，见下方严格约束）。
  - `full`：强制维持全量增量镜像（高频重复 `sync`/`bisync` 场景）。
  - `off`：纯无状态远程查询。

#### 2. L0 进程内真 LRU + 轻邻接索引（安全且高速的点操作/批量上传加速）
- 将 [gdrive/backend/mod.rs:380](file:///D:/Develop/Personal/rship/crates/rship-backends/src/gdrive/backend/mod.rs#L380) 的 `if map.len() >= 16_384 { map.clear(); }` 替换为容量 16,384 的**真实 LRU**，避免热目录在阈值处周期性全清空抖动。
- 同步维护轻量的 `parent_id -> SmallVec/HashSet<child_key>` 邻接索引，让 `invalidate_dir_cache_for_id` 的子孙级联剔除从 `O(16,384)` 全表扫描降至 `O(受影响子树大小)`。
- **关于跨进程持久化稀疏提示（明确红线）**：
  - **绝不引入无增量游标校验的持久化 `dir_hints` 表**（杜绝外部改名/移入回收站时的 `200 OK` 静默写错目录风险）。
  - 只有在显式需要跨多条短命 CLI 复用目录 ID 时，才允许引入 **Cursor-Validated Sparse Hints**：冷启动先调一次 `O(1)` 的 `changes.getStartPageToken`（~50ms，0 全盘扫描）记录 `hint_token`；后续进程信任持久化提示前先做一次 `O(Δ)` 增量校验，只剔除/更新命中节点及其子孙（若变更超过 3 页或返回 `410` 则直接清空提示并重取 token）。

#### 3. 巨型网盘（10 万~100 万+ 文件夹）的 4 重有界保护
1. **流式有界内存 Bootstrap**：移除 [inventory.rs:50-163](file:///D:/Develop/Personal/rship/crates/rship-backends/src/gdrive/backend/inventory.rs#L50-L163) 在内存中累积全盘 ID 的 `visited_dirs` / `seen_upserted_ids` `HashSet`，改用基于 SQLite 目标代际 `INSERT OR IGNORE` 去重 + 有界 BFS/DFS 队列分页落盘，原生兼容 GDrive 历史多父目录节点并保证峰值 RSS 严格有界。
2. **大增量回退保护（防 `sync_changes` 爆内存）**：为 `sync_changes_locked` 中的 `all_changes` 和 `moved_in_dirs` 增量积压设置上限（例如累计变更或移入节点数超过 50,000），超限时放弃内存聚合，直接切换为流式 Shadow Generation 重建，守住 `<= 64 MiB` 内存红线。
3. **节点预算熔断 + 持久化 `overflowed_at`（防每次运行反复撞墙）**：`auto` 模式下单次全量建库超过 `max_inventory_nodes`（默认 `500_000`）即中止建库、回滚未激活代际、在 `scope_meta` 持久化 `overflowed_at` 冷却标记（例如 7 天内不再反复尝试全量建库，直接走流式遍历），同时提示用户配置收窄的 `root_folder_id`。
4. **建库后日常同步复杂度恒为 `O(Δ)`**：50 万目录里只有 5 个文件变动时，单次 `changes.list` 仅需 1 次 HTTP 请求即可保持强一致。

---

### 模块 C：单 `DeltaScope` 独立紧凑 Shard + 竞态安全的 Shadow Generation & Token CAS

#### 1. 完整 `DeltaScope` 隔离（根治多 `root_id` / 多视图互踩）
- 扩展 `DeltaScope` 字段，显式纳入影响节点投影的全部维度：
  - `remote_name`、`principal`、`corpus_id`、`root_id`、`view_flags`（如 `shared_with_me`、`trashed_only`）。
- **每个完整 `DeltaScope` 独占一个 SQLite Shard 文件**（`inventory/<sha256(scope)>.db`）：
  - 彻底消除共享盘下不同 `root_id` / 不同 `principal` 共享同一张表时互相删除对方活跃代际的风险（根治 `sync --delete` 误删隐患）。
  - `DeltaInventoryStore` 全部读写方法统一接收 `&DeltaScope`。
  - 表内**彻底省去重复存储冗长的 `remote_name` 和 `corpus_id`**，并复用 `schema.rs` 成熟的位打包编码（`flags` 编码 `EntryKind` + `HashKind` + `trashed` + `raw == nfc` 省略优化 + 二进制 `hash_blob` + 保留 `etag` 与 shortcut 目标字段），50 万节点磁盘占用降低 **60%+**。

#### 2. 紧凑 Schema v2（单 Shard 内无需 `remote_name` / `corpus_id`）

```sql
-- 仅 1 行，记录本 Shard 归属与代际/游标/熔断状态
CREATE TABLE scope_meta (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    remote_name        TEXT NOT NULL,          -- 供 maintenance/inventory.rs 孤儿识别
    scope_fingerprint  TEXT NOT NULL,
    token              TEXT,                   -- 当前已提交的增量游标
    active_generation  INTEGER NOT NULL DEFAULT 0,
    last_allocated_gen INTEGER NOT NULL DEFAULT 0, -- 单调递增发号器，永不碰撞
    overflowed_at      INTEGER,                -- 超 max_inventory_nodes 熔断时间戳
    updated_at         INTEGER NOT NULL
);

-- 紧凑节点表（兼容 GDrive Shortcut target_id/target_mime、etag、多哈希算法）
CREATE TABLE delta_nodes (
    generation   INTEGER NOT NULL,
    file_id      TEXT NOT NULL,
    parent_id    TEXT,
    nfc_name     TEXT NOT NULL,
    raw_name     TEXT,                         -- NULL 表示 raw_name == nfc_name
    flags        INTEGER NOT NULL,             -- EntryKind + HashKind + trashed + shortcut bits
    size         INTEGER NOT NULL DEFAULT 0,
    mtime_ns     INTEGER NOT NULL DEFAULT 0,
    etag         TEXT,
    hash_blob    BLOB,
    extra_meta   TEXT,                         -- 可选：如 GDrive shortcut target_id/mime
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (generation, file_id)
);
CREATE INDEX idx_delta_nodes_parent
    ON delta_nodes(generation, parent_id, nfc_name);
```

#### 3. 严格竞态安全的 MVCC + CAS 协议
1. **原子发号（绝不用 `active_generation + 1`）**：
   - Bootstrap 启动时在 `BEGIN IMMEDIATE` 中执行 `UPDATE scope_meta SET last_allocated_gen = last_allocated_gen + 1 RETURNING last_allocated_gen, active_generation, token`，得到全局唯一的 `my_gen` 与基线 `(expected_gen, expected_token)`。
2. **流式写盘 + CAS 激活**：
   - 抓取期间所有批次写入 `generation = my_gen`（并发读只查 `WHERE generation = active_generation`，零阻塞、崩溃无半成品）。
   - 全部抓取完毕后在单个 `BEGIN IMMEDIATE` 事务中 CAS 激活：
     ```sql
     UPDATE scope_meta
     SET active_generation = ?1, token = ?2, overflowed_at = NULL, updated_at = ?3
     WHERE id = 1
       AND active_generation = ?4
       AND token IS ?5;
     ```
   - 若影响行数为 0，说明并发进程已先一步提交了更新的快照，本进程放弃激活并仅清理 `my_gen`；绝不覆盖更新的快照或回退 `token`。
3. **安全的非活跃代际回收（绝不误杀在途 Bootstrap）**：
   - 严禁普通读进程启动时无锁删除 `generation > active_generation`。
   - 仅在持有本 scope 的同步/清理异步互斥锁（确认无在途 writer）时，按标准 SQLite 兼容的分块语法回收旧代与孤儿代：
     ```sql
     DELETE FROM delta_nodes
     WHERE rowid IN (
         SELECT rowid FROM delta_nodes WHERE generation != ?1 LIMIT 5000
     );
     ```
4. **增量同步 Token CAS**：
   - `apply_change_batch` 携带 `expected_generation` 与 `expected_token`，在 `BEGIN IMMEDIATE` 中先 CAS 更新 `scope_meta.token`；若返回 0 行则 `ROLLBACK` 并返回 `ApplyOutcome::StaleToken`，上层重读最新快照。
5. **与 `StateActor` 和 `maintenance/inventory.rs` 对齐**：
   - **消除 `StateActor` 队头阻塞**：大批量 `inventory` 写入与分块删除不应长时间独占 `journal.db` 所在的单线程 actor（拆分独立 inventory worker 或把 `inventory` 分片操作独立于 `journal` 事务线程），避免大盘建库/清理拖慢正常传输的 `operations` 落盘。
   - **适配 `maintenance/inventory.rs` 空库判定**：检查 `delta_nodes` 实际行数（而非把仅含 1 行空 `scope_meta` 当作非空），确保空缓存分片仍能被 `RemoveEmpty` 正常回收。
   - **v1 → v2 升级零负担**：检测到 `INVENTORY_SCHEMA_VERSION < 2` 时直接 `DROP` 旧缓存表并重建 v2（可重建缓存无需搬运旧脏数据）。

---

### 模块 D：跨进程共享 429 冷却信号（完全与 `journal.db` 解耦）

为避免 `journal.db`（`PRAGMA synchronous = FULL`）锁竞争、不破坏 `ls`/`check`/`--dry-run` 零落盘契约、且保持 `rship-transport` 不依赖 `rship-state` 的分层纯净：

- **存储形式**：在 `<state_dir>/cooldowns/<scope_hash>.json` 写入极小原子临时文件 + rename（内容仅 `{ "backoff_until_ms": ..., "updated_at_ms": ... }`）。
- **零副作用写入门控**：
  - 仅在 `<state_dir>` 已存在且当前并非 `--dry-run` 时才写盘；
  - 正常 2xx 请求**完全不写盘**，仅在真正触发 `429` / `userRateLimitExceeded` 时写入；
  - 冷却上限严格受 `DEFAULT_MAX_RETRY_DELAY`（`30s`）封顶，防御服务端/代理返回异常超大 `Retry-After` 导致全局停摆。
- **防“全员同毫秒齐射”二次惊群**：
  - 并发 CLI 进程的 `ScopedLimiter` 在冷却窗口内被唤醒时，**强制叠加随机去同步抖动（Jitter，如 `0..1500ms`）并同步触发本进程 CUBIC 限流器的 `on_throttle()` 降速**，平滑恢复并发流量。

---

## 5. 分阶段实施计划

| 阶段 | 核心交付 | 涉及 Crate | 关键验收指标 |
|---|---|---|---|
| **Phase 1：可取消异步文件锁 + 全命令 `Ctrl-C`** | 新增零睡眠 `ProcessLock::try_acquire_once`；实现两级异步锁（in-process keyed `Mutex` + `Clock::sleep` 5~50ms 抖动轮询，无 `FollowerReady`）；替换 `acquire_blocking` 与 `FileTokenStore::lock_refresh`（锁路径保持 `<token_file>.lock`）；CLI 所有子命令补齐顶层 `Ctrl-C` `select!`；规范等待提示避免污染 `--json-progress`/`--tui` | `rship-state`, `rship-transport`, `rship-backends`, `rship-cli` | 1. 持锁等待期间 `Ctrl-C` `< 100ms` 退出<br/>2. 8 并发 CLI 触发 OAuth 轮转或同步，模拟 Leader 中途崩溃/取消，无 `invalid_grant` 并发重放<br/>3. Windows delete-pending 并发压力测试通过<br/>4. `VirtualClock` 测试不挂起 |
| **Phase 2：冷启动治理 + L0 真 LRU** | `ListOptions` 新增 `prefer_full_sync`（仅 `sync`/`bisync`/`check`/`dedupe` 置 `true`）；新增 `metadata_cache = auto\|sparse\|full\|off`（透传 `crypt`）；L0 `dir_id_cache` 升级为 16,384 容量真 LRU + 轻邻接索引 | `rship-core`, `rship-backends`, `rship`, `rship-cli` | 1. 无 `token` 时 `rship ls gdrive:sub/dir` 与 `rship ls -R \| head` 0 次触发 `bootstrap`<br/>2. L0 LRU 压测无整表清空抖动且级联失效正确 |
| **Phase 3：单 Scope 紧凑 Shard + MVCC / CAS + 有界内存** | Inventory Schema v2（完整 `DeltaScope` 独立 shard + 紧凑位打包 + `etag`/`hash_kind`/`extra_meta`）；`last_allocated_gen` + CAS 激活 + 持锁分块回收（`WHERE rowid IN (... LIMIT 5000)`）；`bootstrap` 与 `sync_changes` 全面有界内存 + `overflowed_at` 熔断；解耦 `StateActor` inventory 写线程防 HoL 阻塞；适配 `maintenance/inventory.rs` 空库判定 | `rship-core`, `rship-state`, `rship-backends` | 1. 同共享盘不同 `root_id` 并发重建互不干扰，绝不引发 `sync --delete` 误删<br/>2. 模拟 10 万~50 万目录建库中途崩溃，线上快照完整且峰值 RSS `<= 64 MiB`<br/>3. 超 `max_inventory_nodes` 触发 `overflowed_at` 熔断后二次运行无空转抖动<br/>4. 并发 `apply_change_batch` CAS 永不倒退 token |
| **Phase 4：跨进程共享 429 冷却（解耦小文件）** | `rship-transport` 引入可选 `SharedCooldownStore` trait + `<state_dir>/cooldowns/<hash>.json` 原子文件实现（上限 30s、随机 Jitter 唤醒 + 联动 CUBIC `on_throttle`） | `rship-transport`, `rship`, `rship-cli` | 1. 多 CLI 并发模拟 429 场景，总 429 请求数显著下降且无到期齐射雪崩<br/>2. `--dry-run` / 只读无 `state_dir` 场景零文件创建副作用 |
| **Phase 5（后续按需）：OneDrive / Dropbox 独立原生增量加速** | 严格按原生协议建模：OneDrive 保留 `root:/path:` 直达，仅无 `remoteItem` 时启用 `/delta` 全树加速；Dropbox 采用独立 `fold_path` 扁平表对接 `list_folder/continue` | `rship-backends`, `rship-state` | 各自的 conformance 套件全绿且不引入任何寻址性能退化 |

---

## 6. 默认参数与配置清单

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `metadata_cache` | `auto` | `prefer_full_sync = false` 走流式 + L0 LRU；`prefer_full_sync = true` 且未超预算启用增量全量镜像 |
| `max_inventory_nodes` | `500_000` | 单 scope 全量镜像上限；超出后记录 `overflowed_at` 并降级为流式遍历 |
| `overflow_cooldown` | `7d` | 触达 `max_inventory_nodes` 熔断后的冷却期，期间不重复尝试全量建库 |
| `sync_changes_mem_cap` | `50_000` | 单次增量同步累计变更/移入节点内存上限；超限直接切换流式 Shadow Generation 重建 |
| `l0_dir_cache_cap` | `16_384` | 进程内真 LRU 容量（含 `parent -> children` 轻邻接索引） |
| `async_lock_poll_interval` | `5ms..50ms` | 有界随机抖动轮询间隔（经 `Clock::sleep` 注入，防止饥饿与虚拟时钟死锁） |
| `shared_cooldown_max` | `30s` | 跨进程共享 429 冷却封顶时长（唤醒叠加 `0..1500ms` 随机 Jitter 并触发 CUBIC 降速） |
| `lock_wait_notice_after` | `1.5s` | 仅通过 `tracing`/`EventSink` 上报，严格禁止污染 `--json-progress` 与 `--tui` |
