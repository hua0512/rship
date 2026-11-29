import { useId, useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { useCopyToClipboard } from '../../hooks/useCopyToClipboard'
import { useI18n, type Locale } from '../../i18n/context'

interface TranslatorCopy {
  labelRclone: string
  labelRship: string
  safetyNoteLabel: string
  copy: string
  copied: string
  scenarios: Record<
    string,
    {
      label: string
      upgrade: string
    }
  >
}

const COPY: Record<Locale, TranslatorCopy> = {
  en: {
    labelRclone: 'rclone',
    labelRship: 'rship',
    safetyNoteLabel: 'Engine Upgrade',
    copy: 'Copy',
    copied: 'Copied',
    scenarios: {
      import: {
        label: 'Config Import',
        upgrade:
          'Imports 8 cloud backends directly, decrypts AES-256-CTR obscured passwords, writes 0600 permissions, and optionally locks tokens in OS Keyring.',
      },
      copy: {
        label: 'Cloud Copy',
        upgrade:
          'Falcon dual-lane scheduler separates small files ([S]) from multi-part streams ([L]) under a strict <= 64 MiB BufferPool with SQLite WAL resume.',
      },
      sync: {
        label: 'Safe Mirror Sync',
        upgrade:
          'Observation Completeness Gate strictly aborts ALL destination deletions if any remote listing page fails, preventing accidental wipes on flaky networks.',
      },
      bisync: {
        label: 'Two-Way Bisync',
        upgrade:
          'Three-Tree bisync defaults to keep-both conflict preservation with explicit NFC/case collision detection — zero silent overwrites.',
      },
      crypt: {
        label: 'Encrypted Vault',
        upgrade:
          'STREAM OAE2 (64 KiB XChaCha20-Poly1305) hits 1,214 MiB/s local throughput at 52.9 MiB RSS (4.07× faster than rclone) and supports byte-range HTTP reads without downloading the full archive.',
      },
    },
  },
  zh: {
    labelRclone: 'rclone',
    labelRship: 'rship',
    safetyNoteLabel: 'rship 带来的改进',
    copy: '复制',
    copied: '已复制',
    scenarios: {
      import: {
        label: '导入配置',
        upgrade:
          '直接解析 8 种云存储后端配置，自动解密 AES-256-CTR 混淆密码并以 0600 权限写入，还可选把密钥迁入系统密钥环。',
      },
      copy: {
        label: '并发拷贝',
        upgrade:
          'Falcon 双通道调度自动将小文件与大文件分流，缓冲池硬上限控制在 64 MiB RSS 以内，并自带 SQLite WAL 断点续传。',
      },
      sync: {
        label: '安全镜像同步',
        upgrade:
          '目录完整遍历保护会在任意一页目录拉取失败时中止全部删除操作，避免网络抖动引发误删。',
      },
      bisync: {
        label: '双向同步',
        upgrade:
          '三树双向同步默认采用 keep-both 策略保留冲突副本，并主动检出 NFC 与大小写路径冲突，不会静默覆盖文件。',
      },
      crypt: {
        label: '加密库',
        upgrade:
          'STREAM OAE2（64 KiB XChaCha20-Poly1305）本地写入可达 1,214 MiB/s、峰值内存仅 52.9 MiB（比 rclone 快 4.07 倍），并支持通过 HTTP Range 按偏移量随机解密，无需下载整包。',
      },
    },
  },
}

interface Scenario {
  id: string
  rcloneCmd: string
  rshipCmd: string
}

const SCENARIOS: Scenario[] = [
  {
    id: 'import',
    rcloneCmd: 'rclone config show ~/.config/rclone/rclone.conf',
    rshipCmd:
      'rship config import-rclone --dry-run\nrship config import-rclone ~/.config/rclone/rclone.conf\nrship auth keyring-migrate',
  },
  {
    id: 'copy',
    rcloneCmd: 'rclone copy ./photos gdrive:backups/photos --transfers 8 --bwlimit 20M -P',
    rshipCmd: 'rship copy ./photos gdrive:backups/photos --adaptive --bwlimit 20M',
  },
  {
    id: 'sync',
    rcloneCmd: 'rclone sync ./workspace r2:workspace --exclude ".git/" --max-delete 100',
    rshipCmd: "rship sync ./workspace r2:workspace --exclude '.git/' --max-delete 100",
  },
  {
    id: 'bisync',
    rcloneCmd: 'rclone bisync ./notes gdrive:notes --conflict-resolve newer',
    rshipCmd: 'rship bisync ./notes gdrive:notes --conflict-strategy keep-both',
  },
  {
    id: 'crypt',
    rcloneCmd: 'rclone copy ./secrets vault:2026',
    rshipCmd:
      'rship copy ./secrets vault:2026\nrship cat vault:2026/archive.tar --offset 1048576 --count 4096 | xxd',
  },
]

export function RcloneTranslator() {
  const { locale } = useI18n()
  const copyText = COPY[locale] ?? COPY.en
  const baseId = useId()
  const [activeId, setActiveId] = useState('copy')
  const { copied, copy, reset } = useCopyToClipboard()

  const item = SCENARIOS.find((s) => s.id === activeId) ?? SCENARIOS[0]
  const activeCopy = copyText.scenarios[item.id]

  return (
    <div className="not-prose my-5 overflow-hidden rounded-[10px] border border-[var(--border)] bg-[var(--surface)]">
      <div
        className="flex flex-wrap gap-1.5 border-b border-[var(--border)] bg-[var(--chrome)] px-5 py-3"
        role="tablist"
        aria-label="rclone command scenarios"
      >
        {SCENARIOS.map((s) => {
          const active = s.id === activeId
          const label = copyText.scenarios[s.id]?.label ?? s.id
          return (
            <button
              key={s.id}
              id={`${baseId}-tab-${s.id}`}
              type="button"
              role="tab"
              aria-selected={active}
              aria-controls={`${baseId}-panel`}
              onClick={() => {
                setActiveId(s.id)
                reset()
              }}
              className={`cursor-pointer rounded-md border px-3 py-1.5 font-mono text-[12px] font-medium transition-colors ${
                active
                  ? 'border-[var(--brand-line)] bg-[var(--surface)] text-[var(--brand)]'
                  : 'border-transparent text-[var(--muted)] hover:text-[var(--fg)]'
              }`}
            >
              {label}
            </button>
          )
        })}
      </div>

      <div
        id={`${baseId}-panel`}
        role="tabpanel"
        aria-labelledby={`${baseId}-tab-${activeId}`}
        className="grid grid-cols-1 divide-y divide-[var(--border)] md:grid-cols-2 md:divide-x md:divide-y-0"
      >
        <div className="p-5">
          <div className="mb-2.5 font-mono text-[11.5px] font-semibold uppercase tracking-[0.06em] text-[var(--muted)]">
            {copyText.labelRclone}
          </div>
          <pre className="m-0 overflow-x-auto rounded-md border border-[var(--border)] bg-[var(--code-bg)] p-3.5 font-mono text-[12.5px] leading-[1.7] text-[var(--muted)]">
            {item.rcloneCmd}
          </pre>
        </div>

        <div className="p-5">
          <div className="mb-2.5 flex items-center justify-between gap-2">
            <span className="font-mono text-[11.5px] font-semibold uppercase tracking-[0.06em] text-[var(--brand)]">
              {copyText.labelRship}
            </span>
            <button
              type="button"
              onClick={() => void copy(item.rshipCmd)}
              className="inline-flex h-7 cursor-pointer items-center gap-1.5 rounded border border-[var(--border)] bg-[var(--chrome)] px-2.5 font-mono text-[11.5px] text-[var(--fg)]"
            >
              {copied ? <Check size={12} className="text-[var(--ok)]" /> : <Copy size={12} />}
              <span>{copied ? copyText.copied : copyText.copy}</span>
            </button>
          </div>
          <pre className="m-0 overflow-x-auto rounded-md border border-[var(--brand-line)] bg-[var(--code-bg)] p-3.5 font-mono text-[12.5px] leading-[1.7] text-[var(--fg)]">
            {item.rshipCmd}
          </pre>
        </div>
      </div>

      <div className="border-t border-[var(--border)] bg-[var(--chrome)] px-5 py-3 text-[13.5px] leading-[1.6] text-[var(--muted)]">
        <strong className="mr-2 font-mono text-[11.5px] uppercase tracking-[0.05em] text-[var(--fg)]">
          {copyText.safetyNoteLabel}:
        </strong>
        {activeCopy?.upgrade ?? ''}
      </div>
    </div>
  )
}
