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
          'Imports remotes for all 8 cloud providers, decrypts AES-256-CTR obscured passwords, writes 0600 permissions, and optionally locks tokens in OS Keyring.',
      },
      copy: {
        label: 'Cloud Copy',
        upgrade:
          'Falcon dual-lane scheduler separates small files ([S]) from multi-part streams ([L]) under a bounded BufferPool (16 MiB by default) with SQLite WAL resume.',
      },
      sync: {
        label: 'Safe Mirror Sync',
        upgrade:
          'A missing source path fails the run before anything changes, and a failed or incomplete listing turns off all deletes for the run. An existing but empty source still deletes everything, so keep --max-delete.',
      },
      bisync: {
        label: 'Two-Way Bisync',
        upgrade:
          'Three-Tree bisync keeps both versions on conflict by default, flags NFC/case collisions, and merges without deleting on a pair\'s first run.',
      },
      crypt: {
        label: 'Encrypted Vault',
        upgrade:
          'Client-side STREAM OAE2 (64 KiB XChaCha20-Poly1305) with byte-range reads that skip the rest of the archive. In the rship 0.1.2 local benchmark a 1 GiB vault write took 1.27 s at 47 MiB RSS (rclone crypt: 5.44 s); reading it back took 1.40 s (rclone: 0.56 s). The provider still sees sizes and tree shape.',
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
          '直接导入全部 8 个云存储服务的配置，自动解密 AES-256-CTR 混淆密码并以 0600 权限写入，还可选把密钥迁入系统密钥环。',
      },
      copy: {
        label: '并发拷贝',
        upgrade:
          'Falcon 双通道调度自动将小文件与大文件分流，传输缓冲池有上限（默认 16 MiB），并自带 SQLite WAL 断点续传。',
      },
      sync: {
        label: '安全镜像同步',
        upgrade:
          '源路径不存在时任务在改动任何东西之前失败；列举失败或不完整时本次不做任何删除。存在但为空的源目录仍会删除目标端全部文件，所以请保留 --max-delete。',
      },
      bisync: {
        label: '双向同步',
        upgrade:
          '三树双向同步默认采用 keep-both 策略保留冲突副本，主动检出 NFC 与大小写路径冲突，并且同一路径对的首次运行只合并、不删除。',
      },
      crypt: {
        label: '加密库',
        upgrade:
          '客户端 STREAM OAE2 加密（64 KiB XChaCha20-Poly1305），支持按字节区间读取，无需下载整包。rship 0.1.2 本地基准中，写入 1 GiB 加密库用时 1.27 秒、峰值内存 47 MiB（rclone crypt 为 5.44 秒）；读取解密用时 1.40 秒（rclone 为 0.56 秒）。服务商仍能看到文件大小和目录结构。',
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
