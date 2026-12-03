# Provider-Agnostic 多进程协作与分层缓存架构方案（v3）

> **状态**：v3 — 已完成 Phase 1–4 落地、2026-12-03 深度评审修复（全部发现项 R0–R16 已收敛）、第二轮独立评审修复（槽位有序获取、信号处理、同伴冷却波次语义）及性能回归审计加固（§7 跨 Provider 强约束已固化至共享原语与编译期门禁）
> **目标版本**：`v0.1.1`（`inventory/*.db` 升级至 schema v3；遗留 v1 分片由自动维护与 `rship gc --prune-inventory` 自动清理）
> **核心定位**：**CLI 一等公民（单二进制、零强制守护进程、即时 `SIGINT`/`SIGTERM` 取消）** + **跨网盘通用协作基建（Provider-Agnostic Coordination Infrastructure）** + **尊重各网盘原生协议特性** + **有界内存（`<= 64 MiB` RSS）**

---

## 1. 背景与设计原则

此前我们通过失效目录自愈和 `ProcessLock::acquire_blocking` 修复了 Google Drive 持久化目录缓存被外部删除毒化与基础的多进程 `mkdir` 竞态问题。在扩展到全网盘、海量目录（10 万~百万级节点）以及高并发 CLI 调度（如 `xargs -P` 或 `rust-srec`）后，暴露出四类结构性痛点，并在 `v0.1.1` 中系统性解决：

1. **不可取消的阻塞式 OS 文件锁**：`spawn_blocking` 中调用阻塞 `flock` / `LockFileEx`（包括 `ProcessLock::acquire_blocking` 与 `FileTokenStore::lock_refresh`）会长期占住阻塞线程，无法在 Future 丢弃或 `Ctrl-C` 时及时释放。
2. **冷启动全盘扫描误伤窄查询与流式命令**：在 `use_changes_feed = true` 且尚无 `change_token` 时，哪怕执行 `rship ls gdrive:records/2026/12/02`、`rship ls -R gdrive: | head -n 20` 或 `copy`/`move`，也可能触发整盘抓取；且内存内无界变更批次会突破 `64 MiB` RSS 上限。
3. **跨长耗时同步持锁与 `StateActor` 队头阻塞**：在全量 bootstrap 期间持有跨进程文件锁会导致同机其他进程阻塞或超时，而将 inventory 写入与 `journal.db` 放在同一 SQLite 线程上会阻塞传输日志提交。
4. **多进程并发触发 429 雪崩**：同时访问同一云端账号的多个独立 CLI 进程各持独立的内存限流器，在限流窗口内持续冲击远端接口。

### 核心架构原则

- **通用的是“协作与存储基建”，而非把所有网盘塞进同一张树表**：Google Drive（纯 ID 图 + 允许同名兄弟节点 + Shortcut）、OneDrive（原生 Graph `O(1)` 路径直达 + `remoteItem` + `eTag`/`QuickXorHash`）与 Dropbox（扁平路径游标，且 `DeletedMetadata` 不携带 `file_id`/`parent_id`）的协议模型截然不同。OneDrive 与 Dropbox 保持原生 `O(1)` 路径操作；每个支持增量游标的协议族按自身线协议语义设计缓存模型。
- **架构红线 — 绝不跨进程持久化无游标校验的目录提示**：如果外部客户端改名或移走目录（例如 `mv current 2026-12-01 && mkdir current`）或在 Google Drive 中将目录移入回收站，旧 `file_id` 仍会返回 `200 OK`，被动 404 自愈无法拦截，会导致静默写入错误目录或回收站。跨进程持久化的目录缓存仅在绑定已校验增量游标（`scope_meta.validated_at` 处于 `l1_validation_ttl` 内）时才被信任；无有效游标时仅使用单进程 L0 LRU。
- **零强制守护进程，依赖 Rust Future Drop 天然取消**：所有等待原语通过注入的 `Clock::sleep` 轮询，不向公开的 `StorageBackend` / `OAuthProvider` trait 强塞 `&CancelFlag`。丢弃 Future 即可即时取消等待，绝不遗留卡死的阻塞锁线程。
- **正确性依托 SQLite 原子性、租约机制与锁内重读**：长耗时 bootstrap 使用 SQLite 租约（`scope_meta.lease_*`）取代长时文件锁；短时互斥路径（OAuth2 刷新、Drive `mkdir:<prefix>`）在获锁后重读权威状态，不依赖脆弱的无锁唤醒广播。

---

## 2. 网盘协议分类与策略矩阵

所有策略均由 `Capabilities` 与各网盘原生线协议模型驱动：

| 网盘协议家族 | 代表后端 | 原生寻址方式 | `mkdir` 跨进程策略 | 本地增量缓存模型 |
|---|---|---|---|---|
| **扁平对象存储** | S3 / GCS / Azure Blob | `O(1)` Key 直达 | 零锁（无真实目录） | 无 |
| **路径唯一文件系统/协议** | WebDAV / SFTP / Local | `O(1)` 路径直达 | 零锁（`405`/`EEXIST` 幂等收敛） | 无 |
| **路径游标型网盘** | Dropbox | `O(1)` 路径直达 | 零锁（`path/conflict/folder` 幂等收敛） | 预留未来扁平 `fold_path` 表（原生支持无 ID 的 `DeletedMetadata` 与 `rev`） |
| **原生路径 + 增量型网盘** | OneDrive / SharePoint | 原生 Graph `O(1)` 路径直达（`root:/path:`） | 零锁（`conflictBehavior=fail` + `409` 收敛） | 保持原生 `O(1)` 路径直达；未来 `/delta` 仅用于无跨盘 `remoteItem` 的全树扫描加速 |
| **ID 图 + 允许重名网盘** | Google Drive | ID 图解析 + L0 `IndexedDirLru` | `mkdir:<prefix>` 缓存未命中慢路径走异步 `ScopeLocker`（持久化模式下对所有 `metadata_cache` 模式生效） | 单 `DeltaScope` 紧凑 SQLite 分片（schema v3）+ Shadow Generation MVCC + bootstrap 租约 + Token CAS + Shortcut 双 ID 与 `"root"` 别名 |

---

## 3. 行为契约（Contracts）

### 3.1 缓存列举一致性契约

当 Google Drive 从持久化 L1 inventory（`GdriveBackend::stream_cached_entries`）输出目录流时：

- **固定代际（Pinned Generation）**：列举开始时通过 `get_active_generation` 读取并固定当前 `active_generation`，随后所有的前缀解析、子项列举与 Shortcut 目标查找全部走带代际校验的单语句 `scope_meta LEFT JOIN delta_nodes` 自动提交查询（0 次显式 `BEGIN`/`ROLLBACK`，编译期静态 SQL 字符串，覆盖 `find_children_by_name_at_generation`、`list_children_at_generation`、`get_node_at_generation`、`get_nodes_batch_at_generation`）。流式读取期间同步预热进程内 L0 目录缓存、常规文件集合（`BoundedIdSet`）与 Shortcut 映射。
- **代际切换或清空时安全失败（Fail Closed）**：若并发的 Shadow Generation bootstrap 提交了新代际，或 `clear_inventory` 在列举中途清空了该 scope，任意 pinned 查询都会返回 `Ok(None)`，流立即以 `Err(ErrorKind::StateStore)` 中止，绝不静默返回空目录或撕裂视图；同时触发目录完整遍历保护（Observation Completeness Gate），阻止 `sync` 执行任何目标端删除。
- **单目录级一致性（不提供全树快照隔离）**：增量 `changes.list` 提交（`apply_change_batch_cas`）会在当前 `active_generation` 上原地更新行。因此缓存列举提供**等同于实时远端列举的单目录一致性**，**不提供**全树时间点快照隔离（Snapshot Isolation）。

### 3.2 等待、超时与降级契约表

| 操作 / 资源 | 锁与协作机制 | 等待行为与超时 | 通知钩子（`Notice::LockWait`） | 取消能力 | 降级 / 失败行为 |
|---|---|---|---|---|---|
| **GDrive `mkdir:<prefix>`**（缓存未命中慢路径） | 先获取进程内弱引用 `tokio::sync::Mutex` 并在锁内二次检查 L0，仅在仍未命中时按需获取 `ScopeLocker::acquire`（消除同进程并发 worker 串行 OS 文件锁惊群；持久化模式一律用 `FileScopeLocker`，无视 `metadata_cache`；内存/无 sqlite 模式用 `InProcessScopeLocker`） | 有界抖动轮询（`5..=50ms`），**`300s` 超时**（`DEFAULT_SCOPE_LOCK_TIMEOUT`） | 等待超过 **`1.5s`** 后触发一次（`timeout_ms: 300000`） | Future 丢弃即刻取消 | 超时返回 `Err(ErrorKind::LockBusy)` |
| **OAuth2 令牌刷新**（`<token_file>.lock`） | 进程内单飞 `Mutex` + `TokenStore::try_lock_refresh_once`（自定义 store 回退至 `spawn_blocking(lock_refresh)`） | 有界抖动轮询（`5..=50ms`），**超时 `300s`**（`OAUTH_LOCK_TIMEOUT`） | 等待 **`1.5s`** 后发出一次（`timeout_ms: 300000`） | 等待中的 Future 被 drop 时立即取消；在途 HTTP 刷新与落盘在持有 `<token_file>.lock` 的**屏蔽任务**中执行，退出 / `shutdown()` 时**总计**最多排空 **`10s`**（多次排空共享同一预算；超过 `1s` 发出 `Notice::RefreshDrain`） | 获锁后重读 store（同伴已刷新则零冗余刷新）；等待超时返回 `Err(ErrorKind::LockBusy)` |
| **进程并发槽位**（`max_concurrent_processes = N`，全部 7 个 HTTP 后端可选启用） | `<state_dir>/locks/slots/<sha256(quota_group)>.<i>.lock`（`i` ∈ `0..N`）；**未配置时零文件系统活动**；临时（ephemeral）客户端跳过槽位 | 涉及多个远程的命令与 SDK 任务**预先按 `quota_group` 排序一次性预留**全部槽位（`RshipClient::reserve_process_slots`），反向并发任务不会死锁。**异步**：有界抖动轮询（`5..=50ms`）、默认无超时；若客户端已持有排序更靠后的分组，则等待上限为 **`300s`**（`OUT_OF_ORDER_SLOT_WAIT_TIMEOUT`）。**同步**（`RshipClient::resolve`、`resolve_file`）：单次非阻塞探测 | 异步等待 **`1.5s`** 后发出一次（`timeout_ms: 0`，有界时为 `300000`） | Future 被 drop、任务的 `CancelFlag`、CLI 信号或 `shutdown()` 均以 `Cancelled` 结束等待 | 持有至 `RshipClient` 释放 / `shutdown()`（每客户端每 `quota_group` 至多 1 个槽位；关闭开始后绝不再持有）。全部 `N` 个槽位繁忙、或同一客户端正在异步获取该分组时，同步 `resolve` 返回 **`Err(ErrorKind::LockBusy)`**；有界的乱序等待超时同样返回 `LockBusy` |
| **GDrive `catch_up`（`changes.list` 增量追平）** | 进程内 `sync_lock` + `ScopeLocker::try_acquire("sync")` | 有界 **`2s`**（`CATCH_UP_COALESCE_WAIT`）尝试加锁轮询（`5..=50ms` 抖动） | 无 | Future 丢弃即刻取消 | 超过 `2s` 仍繁忙则无锁继续，靠 Token CAS（`MAX_CATCH_UP_CAS_ATTEMPTS = 3`）保证正确性；CAS 耗尽、超内存上限或 token 过期且禁止重建时返回 `NeedsLive` 并实时流式遍历 |
| **GDrive 全量 bootstrap（`bootstrap_inventory`）** | **不持有跨进程文件锁**。使用 `scope_meta` 中的 SQLite 租约字段（`lease_generation`、`lease_owner`、`lease_heartbeat_at`；TTL `120s`，心跳 `30s`） | **永不等待** | 无 | Future 丢弃即刻取消（尽力调用 `abort_bootstrap`；崩溃租约在 `120s` 后自动过期） | 若 `begin_bootstrap` 返回 `Busy`，或心跳/分块写入/提交检测到租约丢失（`LeaseLost`），静默中止暂存代并立即改为实时流式遍历 |
| **GDrive 点操作 L1 校验**（`stat`、`mkdir`、`delete`、单文件读写） | `scope_meta.validated_at` TTL（`l1_validation_ttl`，默认 `60s`）+ 单次非阻塞 `try_lock_owned()` + `ScopeLocker::try_acquire("sync")` | **永不等待、永不重建**；最多拉取 `10` 页 `changes.list`（`MAX_POINT_OP_CHANGE_PAGES`） | 无 | Future 丢弃即刻取消 | 锁忙（退避 `2s`）或出错/溢出/不完整/超 10 页（退避 `30s`，每窗口最多输出 1 条 `warn!`）时立即回退至实时远端查询 + L0 LRU |
| **GDrive 目录列举**（`ls`、`tree`、`size`、`copy`、`move`、`sync`、`bisync`、`check`、`dedupe`） | 见 §4.2 决策矩阵 | **永不等待其他进程的 bootstrap** | 无 | Future 丢弃即刻取消 | 冷启动无重建权限、`BootstrapBusy`、`Overflowed` 或 `NeedsLive` 时一律回退至实时 `stream_remote_dir_from_id` |

---

## 4. 总体架构与核心模块设计

```mermaid
flowchart TD
    CLI["CLI（SIGINT=130 / SIGTERM=143 + Notice 钩子）<br/>SDK（RshipClient）"] --> SLOTS["可选进程并发槽位<br/>state_dir/locks/slots/<sha256(qg)>.<i>.lock<br/>（未配置时零磁盘活动）"]
    CLI --> COORD["ScopeLocker 与 OAuth2 锁<br/>FileScopeLocker / InProcessScopeLocker（300s）<br/>OAuth2 <token_file>.lock + 受保护刷新（10s 排空）"]
    CLI --> COOL["跨进程共享 429 冷却<br/>state_dir/cooldowns/<hash>.json（<=30s，1s 下限）<br/>spawn_blocking 写盘 · 本地与同伴语义分离"]
    CLI --> LIST["意图感知的列举决策矩阵<br/>prefer_full_sync（仅 sync/bisync/check/dedupe）<br/>auto 模式下 depth <= 1 门控"]
    LIST --> GD["GDrive 元数据层<br/>L0 IndexedDirLru（16,384）+ L1 SQLite Schema v3<br/>独立 rship-inventory-actor · 租约 Shadow Gen + CAS"]
```

### 4.1 模块 A：可取消锁、受保护 OAuth2 刷新、CLI 信号与通知钩子

1. **零睡眠单次探测原语与解耦的 `ScopeLocker`**：
   - `ProcessLock::try_acquire_once` / `try_acquire_file_once` 在短时 `spawn_blocking` 中仅做一次非阻塞 `open` + `try_lock` + 活文件身份校验（Unix 校验 `dev`+`ino`；Windows 校验创建时间 + 探针锁），外层使用 `Clock::sleep` 进行 `5..=50ms` 有界抖动轮询（明确**不承诺**跨进程 FIFO 公平）。Windows 下对并发 `sweep_stale_locks` 引起的瞬态 NTFS delete-pending `PermissionDenied` 最多重试 `16` 次（`MAX_TRANSIENT_OPEN_DENIED_RETRIES`），随后快速暴露真实 I/O 错误。
   - `rship_core::state::ScopeLocker` 定义 `acquire(&self, key)`（有界抖动轮询、`300s` 超时、可取消）与 `try_acquire(&self, key)`（单次非阻塞尝试）。
   - `FileScopeLocker`（`rship-state`）将锁文件落盘至 `<state_dir>/locks/<sha256(key)>.lock`（路径格式与 `ProcessLock::try_acquire` 逐字节一致，确保不同版本的 `rship` 仍可互斥），并在首次加锁时惰性创建 `<state_dir>/locks/`。内存模式与无 SQLite 构建使用 `InProcessScopeLocker`（`rship-core`）。
   - `DeltaInventoryStore::acquire_scope_lock` 与 `try_acquire_scope_lock` 保持兼容并委托至同一套底层实现。`GdriveBackend` 将**所有**范围锁（`mkdir:<prefix>`、`catch_up` `"sync"` 合并、点操作 `"sync"` 试锁）统一路由至 `ScopeLocker`，不受 `metadata_cache` 影响，因此持久化模式下的 `sparse` 与 `off` 同样具备跨进程 `mkdir` 互斥且不打开 SQLite。
2. **受保护 OAuth2 刷新（`rship-transport/src/oauth`）**：
   - `FileTokenStore` 通过非阻塞 `try_lock_refresh_once` 竞争 `<token_file>.lock`（超时 `300s`，等待超过 `1.5s` 触发 `Notice::LockWait`）。
   - 获锁并重读磁盘（若同伴已完成轮转则直接复用新令牌）后，向令牌端点发出的 HTTP 请求与 `0600` 原子落盘在**受保护后台 Tokio 任务**中执行，直至轮转后的令牌安全落盘才释放 `<token_file>.lock`。
   - `drain_inflight_refreshes(Duration::from_secs(10))`（幂等，无在途刷新时零等待返回）在 CLI 退出和 `RshipClient::shutdown()` 时调用，避免 `SIGINT`/`SIGTERM` 中断正在轮转的 refresh token。多次排空共享同一预算：一旦某次排空因刷新仍在进行而超时，后续排空立即返回直至该刷新结束，因此退出总等待不超过 `10s`；等待超过 `1s` 时发出 `Notice::RefreshDrain`（“退出前正在完成进行中的 OAuth 令牌刷新”）。
3. **统一 CLI 取消与 `Notice` 钩子**：
   - 启动时安装唯一一个贯穿进程生命周期的信号监听器（`rship-cli/src/signals.rs`），命令各阶段之间不会丢失任何信号。首个 `SIGINT`（退出码 **`130`**）/ Unix `SIGTERM`（退出码 **`143`**）取消当前运行；命令在开始协作式清理（刷写日志 WAL、关闭 `StateActor`、`drain_inflight_refreshes`，随后 `rt.shutdown_timeout(500ms)`）时确认该信号。若无协作订阅者（如普通交互提示），进程立即退出；若命令在 **`2s`**（`SIGNAL_ACK_GRACE`）内未确认（例如阻塞在写入停滞的 stdout 管道或熟模式提示中），进程以该信号的退出码强制退出；第二次信号立即退出。交互式向导的连接测试或 OAuth 授权过程中收到信号时，向导以 `130`/`143` 结束，不再重复提示。
   - 读端提前关闭 stdout（`rship ls -R | head -n 2`）时，`ls`、`tree`、`size`、`hashsum`、`cat`、`check`、`dedupe` 与 `status` 静默以退出码 `0` 结束，不再因 broken pipe 崩溃；其他 stdout 写错误仍按失败处理。
   - `rship_core::notice::{Notice, set_notice_hook, emit_notice}` 将等待提示与终端渲染解耦。当范围锁、OAuth2 刷新锁或进程槽位等待超过 `1.5s` 时，触发一次 `Notice::LockWait { resource, remote, waited, timeout }`：
     - 普通 CLI 模式：向 `stderr` 输出单行告警；实时显示（`--tui` / `--progress`，终端下的默认模式）活跃期间，该行会在下一帧重绘时打印在面板上方，不再被丢弃。
     - `--json-progress` 模式：通过 `errors::format_notice_jsonl` 序列化并经由与进度/错误事件共享的 `errors::write_jsonl_stderr` 写出单行 JSONL（每行一次 `write(2)`，绝不发生行内交错）：
       ```json
       {"event":"notice","kind":"lock_wait","message":"waiting for another rship process holding `mkdir:2026` on `gdrive` (1.5s elapsed, timeout 300s)","remote":"gdrive","resource":"mkdir:2026","timeout_ms":300000,"ts_unix_ms":1700000000000,"waited_ms":1500}
       ```
       （`timeout_ms: 0` 表示无超时上限的等待，例如进程并发槽位）。退出时的刷新排空发出 `"kind":"refresh_drain"`，附带 `waited_ms` / `timeout_ms`。

### 4.2 模块 B：元数据缓存策略、决策矩阵、L0 LRU 与租约化 L1 Inventory

1. **意图标记 `ListOptions::prefer_full_sync` 与模式优先级**：
   - 仅全树比对类命令设置 `prefer_full_sync = true`：**`sync`**、**`bisync`**、**`check`**、**`dedupe`**。**`copy`**、**`move`**、`ls`、`tree`、`size`、`hashsum` 以及 `bisync` 的单文件空边探测均保持 `prefer_full_sync = false`。`CryptoBackend` 会将该标记完整透传给内层后端。
   - 生效优先级（由高到低）：
     1. `--no-changes-feed`（`allow_changes_feed = false`）→ **始终强制为 `sparse`**（覆盖 `--metadata-cache`、`RSHIP_METADATA_CACHE` 与远程配置）。
     2. `--metadata-cache <auto|sparse|full|off>` / `RSHIP_METADATA_CACHE`（`RuntimeOptions::metadata_cache`）。
     3. `config.toml` 中远程段的 `metadata_cache`（透传至 `crypt -> gdrive` 等嵌套包装）。
     4. 兼容旧配置 `use_changes_feed`：`true` 映射为 **`auto`**，`false` 映射为 **`sparse`**（均未配置时，`GdriveRemoteConfig` 默认 `auto`，底层 `GdriveConfig::new` 默认 `sparse` 直至显式设置）。

2. **Google Drive 列举决策矩阵（`tree/listing.rs`）**：

   | 模式 | Token 状态 | `prefer_full_sync` | 前缀深度（`segments().count()`） | 溢出冷却期 | 执行策略 |
   |---|---|---|---|---|---|
   | `off` | 任意 | 任意 | 任意 | 任意 | 实时流式遍历（L0 关闭，L1 关闭） |
   | `sparse` | 任意 | 任意 | 任意 | 任意 | 实时流式遍历（L0 开启，L1 关闭；`mkdir` 仍走 `FileScopeLocker`） |
   | `auto` | 无 | `false` | 任意 | 任意 | 实时流式遍历，**0 次** change-feed RPC，不写 token |
   | `auto` | 无 | `true` | `> 1` | 任意 | 实时流式遍历，**0 次** change-feed RPC（保护深层子目录同步） |
   | `auto` | 无 | `true` | `<= 1` | 冷却中 | 实时流式遍历（跳过冷却期内的重复 bootstrap） |
   | `auto` | 无 | `true` | `<= 1` | 未冷却 | 租约化 `bootstrap_inventory`（受 `max_inventory_nodes` 上限保护）；遇 `Busy` 或 `Overflowed` → 实时流式遍历 |
   | `auto` | 有 | 任意 | 任意 | 冷却中 | 实时流式遍历 |
   | `auto` | 有 | `false` 或深度 `> 1` | 任意 | 未冷却 | `catch_up(allow_rebuild = false)` → 新鲜则输出 pinned-gen 缓存流；遇 `NeedsLive` → 实时流式遍历 |
   | `auto` | 有 | `true` | `<= 1` | 未冷却 | `catch_up(allow_rebuild = true)` → 输出 pinned-gen 缓存流；token 过期或超内存上限时走租约重建；遇 `Busy`/`Overflowed` → 实时流式遍历 |
   | `full` | 无或过期 | 任意 | 任意 | 忽略 | 租约化 `bootstrap_inventory`（不触发 `max_inventory_nodes` 溢出熔断）；遇 `Busy` → 实时流式遍历 |
   | `full` | 有 | 任意 | 任意 | 忽略 | `catch_up(allow_rebuild = true)` → 输出 pinned-gen 缓存流；遇 `Busy` → 实时流式遍历 |

3. **L0 `IndexedDirLru`（`gdrive/backend/dir_cache.rs`）**：
   - 固定容量 `16,384`（`L0_DIR_CACHE_CAPACITY`），采用嵌入式双向链表（`slots` + `free` 空闲槽复用表）配合 `by_parent` / `by_folder` 邻接索引：实现 `O(1)` 查询与淘汰（无阈值全清抖动），以及 `O(受影响子树)` 的级联失效（带环路防护的 BFS）。

4. **L1 Inventory Schema v3、独立执行线程与租约协作（`rship-state`）**：
   - 独占独立 OS 线程（`rship-inventory-actor`），确保大规模 bootstrap、分块回收旧代际（`CHUNKED_DELETE_LIMIT = 5_000` 行/事务）以及 SQLite `busy_timeout` 等待绝不阻塞 `journal.db` 或 `baselines/*.db`。非活跃代际回收使用严格索引范围删除（`generation < ?` / `generation > ?`）配合 actor `PendingPrune` 队列在 5,000 行分块间隙交错处理读写请求，**严禁在热路径同步执行 `VACUUM`**（空间收缩交由周期性维护 `maintenance/inventory.rs` 与显式 `clear_inventory` / `rship gc --vacuum` 完成）。
   - 每个 `DeltaScope` `(remote_name, principal, corpus_id, root_id, view_flags)` 映射为 `<state_dir>/inventory/<sha256("v2\0" + fields)>.db`（`WAL + NORMAL`、`PRAGMA cache_size = -4096`、`mmap_size = 0`、`INVENTORY_SCHEMA_VERSION = 3`，支持 `v1 -> v2 -> v3` 链式迁移）：
     - `scope_meta`：`id`、`remote_name`、`scope_fingerprint`、`token`、`active_generation`、`last_allocated_gen`、`overflowed_at`、`updated_at`、`lease_generation`、`lease_owner`、`lease_heartbeat_at`、`validated_at`。`get_validation_state` 单次 IPC 返回 `(token, validated_at, active_generation, overflowed_at)`。
     - `delta_nodes`：紧凑位打包元数据（复合主键 `PRIMARY KEY (generation, file_id)` + `idx_delta_nodes_parent(generation, parent_id, nfc_name)`）。
   - **租约化 Shadow Generation 生命周期**：
     - `begin_bootstrap(scope, now, owner)` 在单个 `BEGIN IMMEDIATE` 事务中检查是否存在活跃租约（`lease_heartbeat_at >= now - 120s`）；若空闲或已过期，则分配 `my_gen = last_allocated_gen + 1` 并夺取租约，否则返回 `BootstrapBegin::Busy`。
     - `write_bootstrap_chunk(scope, generation, nodes, now)` 显式接收 `now`，在同一事务中校验租约归属与存活（`lease_generation == generation AND lease_heartbeat_at >= now - 120s`）、续期 `lease_heartbeat_at = now`，并执行 `INSERT OR IGNORE` 返回 `BootstrapChunkResult { inserted, new_dir_ids, lease_held }`（彻底消除无界内存 `visited_dirs` 集合）。
     - `heartbeat_bootstrap(scope, generation, now)` 执行同样的存活校验（`lease_heartbeat_at >= now - 120s`），确保卡死的构建者无法在租约过期被接管/清理后复活旧租约。
     - `commit_bootstrap(scope, session, token, now)` 原子校验 `active_generation`、`token`、`lease_generation` 及 `lease_heartbeat_at >= now - 120s`，切换 `active_generation`、写入 `validated_at = now`、清空租约字段，并入队 `PendingPrune` 以每批 5,000 行索引范围分块交错清理旧代际。
   - **增量同步内存上限与只读退化保护**：`sync_changes` / `catch_up` 在计入 `sync_changes_mem_cap`（默认 **`20_000`** — 根据 release 实测 RSS 从 `50_000` 下调，见 §5）前先按 `file_id` 去重并过滤不可同步对象（如仅可导出的 Workspace 文档）。超限时立即释放缓冲，并在允许重建时切换为有界流式租约 bootstrap，否则返回 `NeedsLive(MemCapExceeded)`。对于 `!allow_rebuild` 的只读列举（`ls`/`copy`/点操作），额外施加 `MAX_POINT_OP_CHANGE_PAGES` 页数上限并在进程内负缓存已过期/超限的 token（不清空 `scope_meta.token`，保持并发 `sync` 的重建路径不变）。
   - **L0 优先与点操作 L1 校验（`L1ValidationTracker` + `common::delta::ensure_l1_point_op_ready`）**：共享无锁 `rship_core::state::L1ValidationTracker` 缓存本进程观察到的 `validated_at`，使 L0 命中在 `l1_validation_ttl`（默认 `60s`；`"0s"` 关闭）内实现 **0 SQLite IPC、0 锁、0 RPC**；点操作 7 步校验状态机、有界 2s `"sync"` 锁合并（`try_acquire_sync_lock_bounded`）与租约属主生成（`make_bootstrap_lease_owner`）已抽离至协议无关的 `rship_backends::common::delta` 供所有增量网盘共用；`mkdir` 新建目录直写 L1 且 `catch_up` 仅在目录身份真正变更时驱逐 L0；常规文件 ID 记入有界 `rship_backends::common::BoundedIdSet`（上限 65,536）以短路覆盖上传、服务端拷贝与 `open_read` 的 Shortcut 探测。TTL 过期后执行至多一次非阻塞试锁与有界 `catch_up(allow_rebuild = false, max_pages = Some(10))`，配合进程内负缓存退避（锁忙 `2s`；出错/溢出/不完整/超 10 页 `30s`，每窗口最多 1 条 `warn!`）。
   - **遗留 v1 分片清理与活跃租约保护**：包含 v1 表（`gdrive_nodes` 或 `change_tokens`）且缺少 `scope_meta` 的分片被归类为 `RemoveLegacy`，由定时自动维护（`MaintenanceReport::pruned_legacy_inventories`）和 `rship gc --prune-inventory`（`InventoryPruneReport::removed_legacy`）自动删除。持有活跃 bootstrap 租约的分片绝不会被当成空分片误删；v2/v3 分片在维护扫描中直接读取 `scope_meta.updated_at` 而不全表扫描 `delta_nodes`。

### 4.3 模块 C：跨进程 429 冷却、`quota_group` 与可选进程并发槽位

1. **零 SQLite 耦合的冷却存储（`rship-transport/src/cooldown.rs`）**：
   - 存放于 `<state_dir>/cooldowns/<hash>.json`，`<hash>` 为 `sha256("rship-cooldown-v2\0" + effective_quota_group + "\0" + plane)` 的前 24 位小写十六进制字符（`plane` ∈ `"control" | "data" | "any"`）。`effective_quota_group` 默认取 `remote_name`，配置 `quota_group` 后多个指向同一账号的远程别名可共享同一冷却窗口。
   - **无状态目录零副作用**：若磁盘上不存在 `state_dir`，读取返回 `None` 且写入静默跳过；`cooldowns/` 通过非递归 `create_dir` 创建。移除了旧的 `read_only_state` 限制，只要 `state_dir` 存在，只读命令（`ls`、`check`、`cat`）也会参与共享冷却。
   - **脱离异步 worker 的串行单调合并写**：`ScopedLimiter` 通过发后即忘（fire-and-forget）的 `tokio::task::spawn_blocking` 异步写盘。写入端先争抢同 scope 锁文件 `cooldowns/<hash>.lock`（非阻塞 `try_lock` 预算 `50ms`，争用则尽力跳过），重读并仅对合法窗口取最大值合并，写入独立临时文件并以 `(1, 2, 4ms)` 瞬态退避原子 `rename`，同时顺带清理超过 `1h` 的残留 `.*.tmp` 文件。 写入因锁争用被跳过或失败时，限速器会重置写入标记，由下一次限流信号重试广播；`RshipClient::shutdown()` 会在 `1s` 内冲刷待写入的冷却记录，确保最后的窗口对同伴可见。
   - **时钟偏移与损坏校验**：若 `updated_at_ms > now + 5s`、`backoff_until_ms - updated_at_ms` 超出 `[0, max_cooldown]` 或 `backoff_until_ms > now + max_cooldown + 5s`（`DEFAULT_SHARED_COOLDOWN_MAX = 30s`），该记录在读取时被忽略、在写入时被直接覆盖。
2. **限流器语义（`rship-transport/src/limiter.rs`）**：
   - **本地暂停与跨进程 1s 广播解耦**：`record_throttle_cooldown(local_pause, shared_broadcast)`（由 `record_throttle_with_cooldown` 统一封装）将**本进程暂停**与**跨进程文件广播**分离：
     - 响应携带显式 `Retry-After` 时，两端均按精确窗口暂停（广播向上钳位至 `MIN_SHARED_THROTTLE_COOLDOWN = 1s`，上限 `max_cooldown = 30s`）。
     - 响应**无** `Retry-After`（裸 `429` / `503 SlowDown`）时，`local_pause = Duration::ZERO`（本进程不整机冻结 1s，交由 CUBIC 乘性降速 + per-worker 抖动退避平滑放行），同时 `shared_broadcast >= 1s` 仍写入冷却文件通知每秒轮询一次的同机同伴；进程通过 `own_broadcast_until_ms` 将自己发出的 1s 广播识别为同一波风暴，绝不误判为外部同伴新波次。
   - **单锁单时钟快路径**：`acquire_send_permit` 在无活跃冷却且未到每秒磁盘轮询刻度时，仅需 1 次互斥锁获取与 1 次时钟读取即可完成 TPS + CUBIC 令牌预留。
   - **本地与同伴语义分离**：`record_throttle` 执行单次 CUBIC 乘性降速（`0.5s` 合并窗口）。进程自身触发的暂停（`local_backoff_until_ms`）按精确窗口休眠，**不附加唤醒抖动，也不重复触发 CUBIC 降速**（无论是否接入共享存储）。从磁盘读到的同伴更晚窗口（`peer_backoff_until_ms`）休眠剩余时长并附加 `0..=1500ms` 防二次突发抖动。
   - **每个连续冷却期仅降速一次**：与本进程自身限流或自身广播截止时间相差不超过 `1s`（`PEER_WAVE_TOLERANCE_MS`）的共享截止时间视为同一波风暴并被忽略，近乎同时被限流的各进程按各自的精确截止时间唤醒。只有在上一个窗口结束后静默超过 `2.5s`（`PEER_WAVE_GAP_MS` = 最大抖动 + 轮询间隔）才出现的同伴截止时间才算新一波（降速一次并附加抖动）；此后的延长只会拉长等待。
   - **零读盘惊群与窗口后限速对齐**：`acquire_send_permit` 在读文件*之前*即在互斥锁内抢占 `last_shared_poll_ms`（每 scope 每秒最多 1 次极小文件读），且先完成 Phase 1 冷却休眠，再进入 Phase 2 申请 TPS / CUBIC 令牌。冷却休眠结束后累积的 TPS / CUBIC 令牌被限制为至多 1 个，同时唤醒的等待者按 `--tpslimit` 匀速放行而非突发；已在 Phase 2 休眠的许可若遇到新开启的窗口，会先等待窗口结束再重新限速，绝不在窗口内发送。
   - **令牌端点与对账探测（扣除已等时长）**：OAuth2 刷新限速器的配额分组由令牌 URL 与主体派生，某个提供商令牌端点的 `429` 不会暂停其他提供商或账户的刷新。非幂等请求遇到限流 `503` 时，先记录冷却窗口再发起对账探测，使探测同样遵守该窗口；若对账返回 `ReconcileAction::Retry`，重试等待会扣除对账期间已经等待的冷却时长，避免将同一 `Retry-After` 睡两遍。
   - 全部 7 个 HTTP 后端（`gdrive`、`s3`、`gcs`、`azureblob`、`dropbox`、`onedrive`、`webdav`）的控制面与数据面均已接入。
3. **可选跨进程并发槽位（`rship-transport/src/slots.rs`、`rship/src/client/mod.rs`）**：
   - 全部 7 个 HTTP 远程配置均支持 `max_concurrent_processes = N`（`N >= 1`；`0` 报 `ErrorKind::Config`；未设置则不限制且零文件系统活动）。
   - 使用 `N` 个 OS 建议排他锁文件 `<state_dir>/locks/slots/<sha256(quota_group)>.<i>.lock`（`i` ∈ `0..N`，64 位十六进制摘要）。
   - 每个 `RshipClient` 对同一 `quota_group` 最多持有 1 个槽位直至 `shutdown()` 或释放；进程崩溃时由操作系统内核自动回收。包装远程（如 `crypt`）自动继承内层远程的槽位约束。临时（ephemeral）客户端跳过槽位，底层 `rship::factory::resolve_backend` API 从不获取槽位。
   - 涉及多个远程的命令与 SDK 任务（`copy`/`move`/`sync` 及可选备份目录、`bisync`、`check`）通过 `RshipClient::reserve_process_slots` 预先按 `quota_group` 排序一次性预留全部槽位，因此 `copy a: b:` 与 `copy b: a:` 并发也不会死锁。已持有排序更靠后分组的客户端等待更靠前分组最多 `300s`（`OUT_OF_ORDER_SLOT_WAIT_TIMEOUT`），超时返回 `LockBusy`。
   - 异步等待采用有界抖动轮询（`5..=50ms`），超过 `1.5s` 发出 `Notice::LockWait`，并在 Future 被 drop、任务的 `CancelFlag`、CLI 信号或 `shutdown()` 时以 `Cancelled` 结束（关闭开始后绝不再持有槽位）。同步入口 `RshipClient::resolve` / `resolve_file` 仅做单次探测，在全部 `N` 个槽位繁忙、或同一客户端正在异步获取同一分组时返回 `ErrorKind::LockBusy`。
   - 共享同一 `quota_group` 的远程必须设置相同的 `max_concurrent_processes`（已设置与未设置视为不一致）；不一致时返回 `ErrorKind::Config` 并列出两个远程名。

---

## 5. 量化验收标准与实测数据

| 验收项 | 已验证契约与实测结果 |
|---|---|
| **窄查询与流式命令零冷启动全盘扫描** | 冷启动 `auto` 模式下的 `rship ls`、`rship ls -R \| head`、`copy`、`move` 以及深层前缀 `sync`（深度 > 1）执行 **0 次** `changes.getStartPageToken` / `changes.list` 调用且不写入 token（已由 `phase5_cold_recursive_root_ls_head_drop_makes_zero_changes_feed_calls_and_stores_no_token`、`phase2_transfer_engine_sets_prefer_full_sync_only_for_sync_mode` 与深度门控测试验证）。 |
| **同伴 bootstrap 与点操作零互锁等待** | 同一 `state_dir` 上开启两个独立 `StateActor`：进程 A 停在 bootstrap 中途时，进程 B 的 `list`、`stat`、`mkdir` 立即完成，零等待（`phase1_*` 一致性测试）。 |
| **取消场景下的 OAuth2 令牌轮转安全** | 并发进程与 `SIGINT`/`SIGTERM` 取消下实现 **零 `invalid_grant`**（受保护刷新任务持 `<token_file>.lock` + 退出 `10s` 排空）。*明确排除范围*：若服务端完成轮转后、本地原子 rename 完成前遭遇不可捕获强杀（`SIGKILL` / 断电），属于无服务端幂等键的 OAuth2 协议固有边界，不在本机制覆盖范围内。 |
| **`sync_changes` 峰值内存有界（`<= 64 MiB`）** | 在独立子进程 release 模式下实测（`acceptance_gdrive_sync_changes_mem_cap_rss_under_64mib`，`#[ignore]`，Linux `VmHWM`，`mimalloc` v3，最坏情形下全量更新既有节点）：原默认上限 `50,000` 测得峰值 RSS 为 **`106.21 MiB`**（超标）；将默认 `sync_changes_mem_cap` 下调至 **`20,000`** 后，实测峰值 RSS 为 **`57.75 MiB <= 64.0 MiB`**。 |
| **即时 `SIGINT` / `SIGTERM` 取消** | `SIGINT` 返回 `130`，Unix `SIGTERM` 返回 `143`，第二次信号立即强退；取消路径完整刷写 WAL 与关闭 `StateActor`，并由 `rt.shutdown_timeout(500ms)` 约束退出耗时。命令各阶段之间不会丢失信号；阻塞在停滞 stdout 管道上的命令也会在 `2s` 内退出（`phase6_early_sigterm_never_leaves_a_copy_running`、`phase6_sigint_exits_130_while_stdout_is_a_stalled_pipe`）。 |
| **L0 LRU 16,384 容量稳定性** | 120,000 次确定性随机操作对比参考模型，验证严格 LRU 淘汰顺序、插入零悬崖式清空，以及全部失效后内部索引（`by_key`、`by_parent`、`by_folder`）与 `free` 槽位表 100% 归零一致（`phase5_indexed_dir_lru_16384_capacity_100k_ops_model_check_and_cleanup`）。 |
| **跨进程 429 风暴抑制** | 多客户端共享 `FileCooldownStore` 对战 `429 + Retry-After: 5` 模拟服务端，验证总限流请求数受控、窗口过期后无超出 `--tpslimit` 的突发、`state_dir` 不存在时零文件写入，并验证 S3 `SlowDown` 数据面链路。 |
| **跨进程锁等待语义** | 采用**有界抖动轮询（`5..=50ms`）**，`mkdir`/OAuth2 超时 `300s`，进程槽位默认无超时（乱序获取时 `300s`），等待 `1.5s` 发出 `Notice::LockWait`；**不承诺**跨进程严格 FIFO 公平。 |

---

## 6. 参数一览：可配置项 vs 编译期常量

### 6.1 可配置项

| 配置键 / 参数 | 配置位置 | 默认值 | 说明与校验 |
|---|---|---|---|
| `metadata_cache`（`--metadata-cache`、`RSHIP_METADATA_CACHE`） | `[remotes.<name>]`（`gdrive`）、CLI 全局参数、环境变量、`RuntimeOptions`、`GdriveConfig` | `auto`（TOML 远程） | `auto \| sparse \| full \| off`（`none` 为 `off` 别名）。`--no-changes-feed` 始终强制 `sparse`。旧配置 `use_changes_feed = true` 映射为 `auto`，`false` 映射为 `sparse`。 |
| `max_inventory_nodes` | `[remotes.<name>]`（`gdrive`）、`GdriveConfig` | `500_000` | 必须 `> 0`。`auto` 模式冷启动 bootstrap 节点数熔断上限（`full` 模式不启用）。 |
| `overflow_cooldown`（`overflow_cooldown_secs`） | `[remotes.<name>]`（`gdrive`）、`GdriveConfig` | `"7d"`（`604_800s`） | 时长字符串（`>= 1s` 或 `"0s"`）。触发 `max_inventory_nodes` 后跳过重复 `auto` 冷启动的冷却期。 |
| `sync_changes_mem_cap` | `[remotes.<name>]`（`gdrive`）、`GdriveConfig` | **`20_000`** | 必须 `> 0`。根据 release RSS 实测从 `50_000` 下调，确保最坏情形峰值 RSS `<= 64 MiB`（实测 `57.75 MiB`）。 |
| `l1_validation_ttl` | `[remotes.<name>]`（`gdrive`）、`GdriveConfig` | `"60s"` | 时长字符串（`"0s"` 关闭点操作对 L1 的信任）。 |
| `quota_group` | `[remotes.<name>]`（全部 7 个 HTTP 后端）、`*Config` | 远程名 | 非空字符串；将指向同一账号的多个远程别名聚合至同一冷却文件与进程槽位组。 |
| `max_concurrent_processes` | `[remotes.<name>]`（全部 7 个 HTTP 后端） | 未设置（不限） | 设置时必须 `>= 1`，且同一 `quota_group` 内所有远程须取相同值。未设置时零文件系统活动。 |
| `max_cooldown` | `FileCooldownStore::with_max_cooldown`（SDK） | `30s` | 持久化与执行共享冷却窗口的硬上限（`DEFAULT_SHARED_COOLDOWN_MAX`）。 |

### 6.2 编译期常量

| 常量名 | 所在模块 | 数值 | 作用 |
|---|---|---|---|
| `BOOTSTRAP_LEASE_TTL_SECS` | `rship-core::state` | `120s` | 崩溃 bootstrap 租约过期可被接管的时间阈值 |
| `BOOTSTRAP_HEARTBEAT_INTERVAL_SECS` | `rship-core::state` | `30s` | bootstrap 抓取过程中的租约心跳续期间隔 |
| `AUTO_MIRROR_MAX_PREFIX_DEPTH` | `rship-backends::gdrive` | `1` | `auto` 模式下允许 `prefer_full_sync = true` 冷启动 bootstrap 的最大前缀深度 |
| `L0_DIR_CACHE_CAPACITY` | `rship-backends::gdrive` | `16_384` | 进程内 `IndexedDirLru` 容量上限 |
| `MAX_POINT_OP_CHANGE_PAGES` | `rship-backends::gdrive` | `10` | 点操作 L1 校验单次最多拉取的 `changes.list` 页数 |
| `POINT_OP_LOCK_BUSY_BACKOFF_MS` | `rship-backends::gdrive` | `2_000ms` | 点操作校验遇 `"sync"` 锁忙时的负缓存退避 |
| `POINT_OP_FAILURE_BACKOFF_MS` | `rship-backends::gdrive` | `30_000ms` | 点操作校验失败/溢出/不完整时的负缓存退避 |
| `CATCH_UP_COALESCE_WAIT` | `rship-backends::gdrive` | `2s` | `catch_up` 跨进程试锁合并的最大等待时长 |
| `MAX_CATCH_UP_CAS_ATTEMPTS` | `rship-backends::gdrive` | `3` | `catch_up` 退回 `NeedsLive` 前的 Token CAS 重试次数 |
| `INVENTORY_FLUSH_BATCH` | `rship-backends::gdrive` | `2_000` | 单次 `write_bootstrap_chunk` 写入行数 |
| `CHUNKED_DELETE_LIMIT` | `rship-state::actor::delta` | `5_000` | 清理非活跃 Shadow Generation 时每事务删除行数 |
| `DEFAULT_SCOPE_LOCK_TIMEOUT` | `rship-state::lock` | `300s` | `FileScopeLocker::acquire`（`mkdir:<prefix>`）异步等待超时 |
| `OAUTH_LOCK_TIMEOUT` | `rship-transport::oauth` | `300s` | `<token_file>.lock` 异步等待超时 |
| 锁/槽位等待通知阈值 | `lock.rs`、`oauth/mod.rs`、`slots.rs` | `1.5s` | 触发 `Notice::LockWait` 的等待时长阈值 |
| 锁/槽位轮询抖动区间 | `lock.rs`、`oauth/mod.rs`、`slots.rs` | `5..=50ms` | 有界抖动 `Clock::sleep` 轮询间隔 |
| OAuth 刷新排空预算 | `rship/client`、`rship-cli/main` | `10s` | 退出或 `shutdown()` 调用 `drain_inflight_refreshes` 的总等待上限（多次排空共享该预算） |
| CLI 运行时关闭超时 | `rship-cli/main.rs` | `500ms` | 结束或取消后 `rt.shutdown_timeout` 的退出兜底时限 |
| `SHARED_COOLDOWN_POLL_INTERVAL_MS` | `rship-transport::limiter` | `1_000ms` | 单 scope 磁盘轮询 `cooldowns/<hash>.json` 的最小间隔 |
| `SHARED_COOLDOWN_WAKE_JITTER_MAX_MS` | `rship-transport::limiter` | `1_500ms` | 仅对同伴冷却窗口附加的防惊群随机唤醒抖动上限 |
| `MIN_SHARED_THROTTLE_COOLDOWN` | `rship-transport::limiter` | `1s` | 控制面与数据面限流冷却窗口的统一下限 |
| `SHARED_COOLDOWN_WRITE_COALESCE_MS` | `rship-transport::limiter` | `250ms` | 触发重写冷却文件所需的最小截止时间推进量 |
| `COOLDOWN_CLOCK_SKEW_TOLERANCE_MS` | `rship-transport::cooldown` | `5_000ms` | 校验落盘冷却时间戳时允许的前向时钟偏移 |
| `COOLDOWN_LOCK_RETRY_BUDGET` | `rship-transport::cooldown` | `50ms` | `FileCooldownStore` 争抢 scope 写锁的预算（超时尽力跳过） |
| `STALE_COOLDOWN_TMP_MAX_AGE` | `rship-transport::cooldown` | `3_600s`（`1h`） | 清理残留 `cooldowns/.*.tmp` 文件的最小存活时间 |
| `PEER_WAVE_TOLERANCE_MS` | `rship-transport::limiter` | `1_000ms` | 与自身限流截止时间相差在此范围内的共享截止时间视为同一波风暴（忽略） |
| `PEER_WAVE_GAP_MS` | `rship-transport::limiter` | `2_500ms` | 上一个窗口结束后需静默多久，同伴截止时间才算新一波（触发一次 CUBIC 降速） |
| `OUT_OF_ORDER_SLOT_WAIT_TIMEOUT` | `rship-transport::slots` | `300s` | 客户端已持有排序更靠后的 `quota_group` 时的槽位等待上限 |
| `SIGNAL_ACK_GRACE` | `rship-cli::signals` | `2s` | 已订阅信号的命令确认首个信号的宽限期，超时后进程退出 |
| `REFRESH_DRAIN_NOTICE_AFTER` | `rship-transport::oauth` | `1s` | 排空等待超过该时长后发出 `Notice::RefreshDrain` |

---

## 7. 推广到其他 Provider 时的固化强约束（Phase 5 及后续必守红线）

面向未来接入增量缓存（如 OneDrive `/delta`、Dropbox `list_folder/continue`）或新增任意云端 Provider 时，以下 **7 条约束**已通过共享原语、编译期穷举检查与性能回归测试固化，新实现必须遵守：

| # | 领域 | 强约束（Hard Invariant） | 复用原语 / 强制机制 |
|---|---|---|---|
| **1** | **限流与跨进程冷却** | **严禁**将无 `Retry-After` 的 429/503 跨进程 `1s` 广播下限当作本进程 `local_pause`（否则整机 worker 冻结 1s）。控制面统一走 `common::http::execute_with_policy*`，数据面统一调用 `ScopedLimiter::record_throttle_with_cooldown(retry_after, DEFAULT_DATA_THROTTLE_COOLDOWN)`；非幂等 reconcile 返回重试时必须扣除对账期间已等待的冷却时长。 | `rship_transport::ScopedLimiter::{record_throttle_cooldown, record_throttle_with_cooldown}`、`rship_backends::common::http` |
| **2** | **L0 优先与单次 IPC** | L0 内存缓存命中且未过 `l1_validation_ttl` 时必须 **0 SQLite IPC、0 锁、0 RPC**；点操作读取 L1 校验状态与溢出冷却状态必须合并为单次 IPC（`ValidationState`）；新建/写入路径应直写 L1 并更新 L0，增量变更仅在对象身份（父目录/名称/类型/删除状态）真实变化时才驱逐 L0；流式缓存列举须同步回填 L0。 | `rship_core::state::{ValidationState, L1ValidationTracker}`、`rship_backends::common::delta::{ensure_l1_point_op_ready, try_acquire_sync_lock_bounded, make_bootstrap_lease_owner}` |
| **3** | **有界内存集合与先过滤再计数** | 严禁在长生命周期后端中存放无界 `HashSet`/`HashMap`。常规文件/负缓存集合一律限定容量并在增删抖动下压缩队列；增量变更批次在计入 `sync_changes_mem_cap` 之前必须先按对象 ID 去重并过滤不可同步条目（避免海量同文件反复修改或不可导出文档误触上限）。 | `rship_backends::common::{BoundedIdSet, BoundedSessionMap}` |
| **4** | **只读列举的有界退化** | `!allow_rebuild` 路径（`ls`、`copy`、点操作自愈）**不得**清空持久化 `scope_meta.token`，但必须同时具备：① 进程内过期/超限游标负缓存（避免重复 `ls` 每次重放几十页失败请求）；② 严格的页数上限（`MAX_POINT_OP_CHANGE_PAGES`）。 | 进程内 `stale_catch_up_token` 模式 + `max_pages` 上限 |
| **5** | **存储热路径零阻塞与锁序** | ① 快照代际查询一律用单语句 `LEFT JOIN` 自动提交（0 `BEGIN`/`ROLLBACK`、编译期静态 SQL 字符串）；② 大规模旧代际回收必须使用严格索引范围分块删除并交错响应读写（`PendingPrune`），**严禁**在同步热路径调用 `VACUUM`（交由 `maintenance` 与 `gc` 收缩）；③ 若需跨进程写锁，必须先获取进程内互斥锁并在锁内二次检查 L0，仅在仍未命中时才拿 `ScopeLocker` 跨进程文件锁；④ 非阻塞后台维护锁使用 `try_acquire_file_once`（零同步忙等）。 | `rship_state::actor::delta`、`rship_state::lock::ProcessLock::try_acquire_file_once`、`rship_core::state::ScopeLocker` |
| **6** | **SDK 后端实例共享策略** | 新增 `RemoteConfig` 变体或包装层时，必须在编译期显式声明 `RemoteConfig::retains_buffer_pool()`（无 `_` 通配分支）：不持有 `BufferPool` 的后端在传入 `pool_override` 时仍复用强缓存 `backend_cache`（保证同任务 `src`/`dst`/`--backup-dir` 共享 L0 与进程内锁）；持有 `BufferPool` 的包装层走 `(BackendCacheKey, pool.identity_key())` 弱缓存，确保临时缓冲池随任务释放。快捷点操作（`stat`/`delete`）遇 `Cancelled \| LockBusy \| Config` 禁止降级重试。 | `RemoteConfig::retains_buffer_pool()`（编译期穷举）、`BufferPool::identity_key()`、`RshipClient::ephemeral_pool_backend_cache` |
| **7** | **异步热循环与确定性回归门禁** | 高频 `tokio::select!` 循环必须在循环外 `pin!` `CancelFlag::cancelled()`（禁止每次迭代重建 `Notify` 等待器）；流式 CLI `stdout` 写入须经大缓冲 `BufWriter`。每个新接入增量缓存或自定义重试路径的 Provider 必须附带 `VirtualClock` 性能回归测试，覆盖：① 无头 429 本地并发不被 1s 冻结且同伴收到 1s 广播；② TTL 追平不驱逐自建目录；③ 常规文件读/覆盖/服务端拷贝零冗余探测 RPC；④ 过期游标重复 `ls` 零重复翻页。 | `CancelFlag::cancelled()`、`VirtualClock`、`perf_*` 回归测试套 |
