import { useState } from 'react'
import { ExternalLink } from 'lucide-react'
import { useI18n, type Locale } from '../../i18n/context'

interface ArchCopy {
  diagramLabel: string
  invariantsLabel: string
  keyTypesLabel: string
  viewCrateOnGitHub: string
  crates: Record<
    string,
    {
      layer: string
      summary: string
      invariants: string[]
    }
  >
}

const COPY: Record<Locale, ArchCopy> = {
  en: {
    diagramLabel: '7-Crate Dependency Topology',
    invariantsLabel: 'Key Responsibilities & Invariants',
    keyTypesLabel: 'Core Modules & Types',
    viewCrateOnGitHub: 'Open crate on GitHub',
    crates: {
      'rship-cli': {
        layer: 'Binary & Interactive TUI',
        summary:
          'Modular CLI binary, borderless live TUI dashboard, OS Keyring migration, credential export/import bundles, and ProviderAdapter auth/GC dispatch.',
        invariants: [
          'Delegates backend creation to rship::factory',
          'Honors NO_COLOR, CLICOLOR_FORCE, TERM=dumb, and --json / --json-progress',
        ],
      },
      rship: {
        layer: 'Ergonomic Rust SDK Facade',
        summary:
          'Top-level library API for Tokio services with zero anyhow in public signatures, lean default = ["local"] features, and shared config/factory.',
        invariants: [
          'Shares one HttpTransport, BufferPool, and StateActor across all workers',
          'Supports ephemeral zero-disk execution via RshipClient::ephemeral()',
        ],
      },
      'rship-backends': {
        layer: '9 Storage Drivers (Feature-Gated)',
        summary:
          'Unified StorageBackend implementations for local, gdrive, s3 (12 presets), dropbox, gcs, azureblob, onedrive, webdav, and sftp.',
        invariants: [
          'Heavy dependencies (russh, rsa, quick-xml) compile only when enabled',
          'Verified by rship_core::conformance::run_backend_conformance()',
        ],
      },
      'rship-crypto': {
        layer: 'STREAM OAE2 Overlay (#![forbid(unsafe_code)])',
        summary:
          'Zero-unsafe, hardware-accelerated (aws-lc-rs AVX2/NEON) 64 KiB seekable XChaCha20-Poly1305 overlay with Argon2id + HKDF and SIV base32 filenames.',
        invariants: [
          'Zeroizes key material automatically on drop',
          'Supports HTTP Range random-access decryption without full-file download',
        ],
      },
      'rship-state': {
        layer: 'Bundled SQLite WAL Persistence',
        summary:
          'Dedicated StateActor persisting transfer intents and resumable upload offsets in WAL mode, plus ephemeral SqliteSyncIndex for 1M-row diffs.',
        invariants: [
          'PRAGMA mmap_size = 0 and bounded page caches (-4096 / -8192)',
          'Cross-platform advisory ProcessLock prevents concurrent state corruption',
          'Per-job liveness locks keep gc and maintenance away from running jobs',
        ],
      },
      'rship-transport': {
        layer: 'Split H2/H1 HTTP & OAuth2 Plane',
        summary:
          'Separates HTTP/2 Control Plane from HTTP/1.1 Data Plane to prevent h2 buffer bloat, paired with CUBIC adaptive rate limiting and OAuth2 PKCE.',
        invariants: [
          'Data plane enforces .http1_only() + byte-progress idle stall watchdog',
          'Supports --proxy, --ca-cert, and --tpslimit uniformly',
          'Never follows https to http; cross-origin redirects drop credentials and never resend a body',
        ],
      },
      'rship-core': {
        layer: 'Engine & Conformance Core',
        summary:
          'Engine kernel with no network or database I/O of its own (backends, journal and clock are injected; it only touches local files for spools, the delete spill log and memory probing): BufferPool byte semaphore, Falcon dual-lane scheduler, Three-Tree bisync planner, FilterSet, and ChaosBackend DST.',
        invariants: [
          'Anti-deadlock rule: tasks hold at most one PooledSlice at a time',
          'A missing root is NotFound, an incomplete listing disables deletes, and directories are never deleted recursively',
        ],
      },
    },
  },
  zh: {
    diagramLabel: '7-Crate 工作区依赖关系',
    invariantsLabel: '核心职责与设计约束',
    keyTypesLabel: '关键模块与类型',
    viewCrateOnGitHub: '在 GitHub 查看源码',
    crates: {
      'rship-cli': {
        layer: '单二进制 CLI 与实时 TUI',
        summary:
          '独立的 CLI 入口，包含无边框实时 TUI 看板、系统密钥环迁移、跨主机凭据包导出/导入，以及基于 ProviderAdapter 的认证与 GC 调度。',
        invariants: [
          '所有存储后端的构建均委托给 rship::factory 统一处理',
          '遵循 NO_COLOR / TERM=dumb，并支持 --json 与 --json-progress 结构化输出',
        ],
      },
      rship: {
        layer: 'Rust SDK 顶层入口',
        summary:
          '面向 Tokio 服务的顶层 SDK crate：公开 API 不暴露 anyhow，默认只启用 local 特性，并共享配置、密钥与工厂逻辑。',
        invariants: [
          '所有并发任务共享同一个 HttpTransport、BufferPool 与 SQLite WAL StateActor',
          '支持通过 RshipClient::ephemeral() 进入纯内存模式，不写磁盘',
        ],
      },
      'rship-backends': {
        layer: '9 种存储驱动（按特性编译）',
        summary: '通过 Cargo feature 按需编译的 9 种存储后端实现，共享流式传输、校验和以及 XML/JWT 等公共模块。',
        invariants: [
          'russh、rsa、quick-xml 等较重依赖只在启用对应特性时才会编译',
          '每个驱动都必须通过通用一致性测试 run_backend_conformance()',
        ],
      },
      'rship-crypto': {
        layer: 'STREAM OAE2 加密层 (#![forbid(unsafe_code)])',
        summary:
          '纯安全代码实现、基于 aws-lc-rs 硬件加速的 64 KiB 可随机读取 XChaCha20-Poly1305 加密层，支持 Argon2id 密钥派生与 SIV base32 文件名加密。',
        invariants: [
          '密钥材料在释放时通过 zeroize 自动从内存清零',
          '支持通过 HTTP Range 按区间随机解密，无需下载整个文件',
        ],
      },
      'rship-state': {
        layer: '内置 SQLite WAL 状态引擎',
        summary:
          '内置基于 SQLite WAL 的 StateActor，用来记录传输意图与分片断点；并提供用于百万级文件对比的临时索引 SqliteSyncIndex。',
        invariants: [
          '强制设置 PRAGMA mmap_size = 0，并将 SQLite 页缓存限制在可控范围（-4096 / -8192）',
          '通过跨平台建议锁 ProcessLock 防止多进程并发写坏状态库',
          '每个作业持有存活锁，gc 与自动维护不会动到正在运行的作业',
        ],
      },
      'rship-transport': {
        layer: 'H2/H1 分离传输与 OAuth 2.0 引擎',
        summary:
          '将控制面（HTTP/2）与数据面（HTTP/1.1）拆开以避免 h2 接收缓冲区膨胀，内置 CUBIC 自适应限流、传输停滞看门狗与 OAuth 2.0 PKCE 引擎。',
        invariants: [
          '数据面默认启用 .http1_only()，并按实际传输字节进度检测卡顿超时',
          '统一支持 --proxy、--ca-cert 与全局 --tpslimit 速率限制',
          '不跟随 https 到 http 的重定向；跨域重定向会去掉凭据，且不会重发请求体',
        ],
      },
      'rship-core': {
        layer: '核心引擎与一致性测试',
        summary:
          '自身不做网络或数据库 I/O 的引擎内核（后端、日志库和时钟都由外部注入；只在临时缓存文件、删除溢出日志和内存探测时读写本地文件）：涵盖 BufferPool 字节信号量、Falcon 双通道调度、三树双向同步规划器、FilterSet 以及 ChaosBackend 确定性测试。',
        invariants: [
          '防死锁约束：单个任务同一时间最多持有 1 块 PooledSlice 缓冲',
          '根目录不存在即报 NotFound，列举不完整时不做任何删除，目录永远不会被递归删除',
        ],
      },
    },
  },
}

interface CrateNode {
  id: string
  name: string
  types: string[]
}

const CRATES: CrateNode[] = [
  { id: 'rship-cli', name: 'rship-cli', types: ['ProviderAdapter', 'tui.rs', 'ops/*', 'ui.rs'] },
  {
    id: 'rship',
    name: 'rship',
    types: ['RshipClient', 'ClientBuilder', 'TransferBuilder', 'BisyncBuilder', 'FailoverPool'],
  },
  {
    id: 'rship-backends',
    name: 'rship-backends',
    types: ['LocalBackend', 'GDriveBackend', 'S3Backend', 'SftpBackend', 'WebDavBackend'],
  },
  {
    id: 'rship-crypto',
    name: 'rship-crypto',
    types: ['CryptBackend', 'StreamEncryptor', 'StreamDecryptor', 'SivNameCipher'],
  },
  {
    id: 'rship-state',
    name: 'rship-state',
    types: ['StateActor', 'SqliteSyncIndex', 'DeltaInventoryStore', 'ProcessLock'],
  },
  {
    id: 'rship-transport',
    name: 'rship-transport',
    types: ['HttpTransport', 'ScopedLimiter', 'PkceSession', 'OAuth2TokenManager'],
  },
  {
    id: 'rship-core',
    name: 'rship-core',
    types: ['StorageBackend', 'BufferPool', 'PooledSlice', 'FalconController', 'FilterSet'],
  },
]

export function ArchitectureGraph() {
  const { locale } = useI18n()
  const copyText = COPY[locale] ?? COPY.en
  const [selectedId, setSelectedId] = useState('rship-core')

  const active = CRATES.find((c) => c.id === selectedId) ?? CRATES[0]
  const activeCopy = copyText.crates[active.id]

  const cratePill = (id: string) => {
    const c = CRATES.find((x) => x.id === id)!
    const copy = copyText.crates[id]
    const isSelected = selectedId === id
    return (
      <button
        key={id}
        type="button"
        aria-pressed={isSelected}
        onClick={() => setSelectedId(id)}
        className={`w-full cursor-pointer rounded-md border px-3 py-2 text-left transition-colors ${
          isSelected
            ? 'border-[var(--brand)] bg-[var(--brand-soft)]'
            : 'border-[var(--border)] bg-[var(--surface)] hover:border-[var(--border-strong)]'
        }`}
      >
        <div className="flex items-center justify-between gap-2">
          <span className="font-mono text-[13px] font-semibold text-[var(--fg)]">{c.name}</span>
          {isSelected && <span className="h-1.5 w-1.5 rounded-full bg-[var(--brand)]" />}
        </div>
        <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--muted)]">
          {copy?.layer ?? c.name}
        </div>
      </button>
    )
  }

  return (
    <div className="not-prose my-5 overflow-hidden rounded-[10px] border border-[var(--border)] bg-[var(--surface)]">
      <div className="border-b border-[var(--border)] bg-[var(--chrome)] px-5 py-3 font-mono text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--muted)]">
        {copyText.diagramLabel}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1.05fr)_minmax(0,1fr)]">
        {/* Interactive Topology Layers */}
        <div
          className="flex flex-col gap-2.5 border-b border-[var(--border)] bg-[var(--bg)] p-5 lg:border-b-0 lg:border-r"
          role="group"
          aria-label="Workspace crates"
        >
          {cratePill('rship-cli')}
          <div className="mx-auto h-3 w-[1px] bg-[var(--border-strong)]" />
          {cratePill('rship')}
          <div className="mx-auto h-3 w-[1px] bg-[var(--border-strong)]" />
          <div className="grid grid-cols-2 gap-2">
            {['rship-backends', 'rship-crypto', 'rship-state', 'rship-transport'].map((id) =>
              cratePill(id),
            )}
          </div>
          <div className="mx-auto h-3 w-[1px] bg-[var(--border-strong)]" />
          {cratePill('rship-core')}
        </div>

        {/* Selected Crate Detail Drawer */}
        <div className="flex flex-col gap-4 p-5">
          <div className="flex items-start justify-between gap-2 border-b border-[var(--border)] pb-3.5">
            <div>
              <div className="font-mono text-[16px] font-bold text-[var(--fg)]">{active.name}</div>
              <div className="font-mono text-[12px] text-[var(--brand)]">
                {activeCopy?.layer ?? ''}
              </div>
            </div>
            <a
              href={`https://github.com/hua0512/rship/tree/main/crates/${active.id}`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 rounded border border-[var(--border)] bg-[var(--chrome)] px-2.5 py-1 font-mono text-[11.5px] text-[var(--fg)] no-underline hover:border-[var(--brand)]"
            >
              <span>{copyText.viewCrateOnGitHub}</span>
              <ExternalLink size={12} />
            </a>
          </div>

          <p className="m-0 text-[14px] leading-[1.65] text-[var(--muted)]">
            {activeCopy?.summary ?? ''}
          </p>

          <div>
            <div className="mb-1.5 font-mono text-[11.5px] font-semibold uppercase tracking-[0.06em] text-[var(--fg)]">
              {copyText.invariantsLabel}
            </div>
            <ul className="m-0 flex flex-col gap-1.5 pl-4 text-[13.5px] leading-[1.6] text-[var(--muted)]">
              {(activeCopy?.invariants ?? []).map((inv) => (
                <li key={inv}>{inv}</li>
              ))}
            </ul>
          </div>

          <div className="mt-auto pt-1">
            <div className="mb-1.5 font-mono text-[11.5px] font-semibold uppercase tracking-[0.06em] text-[var(--fg)]">
              {copyText.keyTypesLabel}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {active.types.map((sym) => (
                <code
                  key={sym}
                  className="rounded border border-[var(--border)] bg-[var(--chrome)] px-2 py-0.5 font-mono text-[12px] text-[var(--fg)]"
                >
                  {sym}
                </code>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
