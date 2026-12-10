import { useState } from 'react'
import { useI18n, type Locale } from '../../i18n/context'

interface VpsLabCopy {
  rship: string
  rclone: string
  title: string
  subtitle: string
  ramBudgetLabel: string
  catGdrive: string
  catLocal: string
  metricRss: string
  metricSpeed: string
  legendRss: string
  legendSpeed: string
  oomBadge: string
  footSyncDiff: string
  footCrashResume: string
}

const COPY: Record<Locale, VpsLabCopy> = {
  en: {
    rship: 'rship 0.1.0',
    rclone: 'rclone (1G: v1.60.1 · NVMe: v1.76.0)',
    title: 'VPS Memory Cliff Simulator',
    subtitle: 'Pick your container RAM ceiling to see which engine triggers the Linux OOM Killer.',
    ramBudgetLabel: 'VPS RAM Limit',
    catGdrive: '1G Live Google Drive',
    catLocal: 'Local NVMe',
    metricRss: 'Peak RSS',
    metricSpeed: 'Throughput',
    legendRss: 'Lower bar = less RAM · Dashed line marks VPS OOM threshold',
    legendSpeed: 'Higher bar = faster completion · MD5 bit-exact verified',
    oomBadge: 'OOM @',
    footSyncDiff: '1,000,000-row SQLite SyncIndex diff (release): 1.55 s · 25.2 MiB RSS (~39% of 64 MiB; 16.6 MiB w/ system allocator)',
    footCrashResume: 'rship 0.1.0 default build (tuned mimalloc v3, no_thp, 2..=8 Tokio workers); Drive figures compare against rclone v1.60.1, a 2022 build. Every workload shown peaked under 64 MiB RSS.',
  },
  zh: {
    rship: 'rship 0.1.0',
    rclone: 'rclone (1G: v1.60.1 · NVMe: v1.76.0)',
    title: 'VPS 内存阈值对比',
    subtitle: '切换容器或 VPS 内存上限，看看在不同负载下谁会先触发 Linux OOM Killer。',
    ramBudgetLabel: 'VPS 内存上限',
    catGdrive: '1G Google Drive 实测',
    catLocal: '本地 NVMe',
    metricRss: '峰值内存 (RSS)',
    metricSpeed: '传输速度',
    legendRss: '柱条越短越省内存 · 红色竖线表示 VPS 内存上限',
    legendSpeed: '柱条越长越快 · 全程 MD5 逐字节校验',
    oomBadge: '超出上限 @',
    footSyncDiff: '百万行（1,000,000）SQLite SyncIndex 差异对比（Release）：1.55 秒 · 25.2 MiB RSS（约为 64 MiB 的 39%，系统分配器为 16.6 MiB）',
    footCrashResume: 'rship 0.1.0 默认构建（调优后的 mimalloc v3、关闭透明大页、2..=8 个 Tokio 工作线程）；Drive 数据的对比对象是 rclone v1.60.1（2022 年构建）。图中所有场景的峰值 RSS 均低于 64 MiB。',
  },
}

interface BenchRow {
  workload: string
  workloadZh: string
  category: 'gdrive' | 'local'
  rshipRss: number
  rcloneRss: number
  rshipPerf: string
  rshipPerfZh: string
  rclonePerf: string
  rclonePerfZh: string
  rssGain: string
  rssGainZh: string
  speedGain: string
  speedGainZh: string
  rshipSpeedPct: number
  rcloneSpeedPct: number
}

const BENCH_ROWS: BenchRow[] = [
  {
    workload: 'GDrive 4×64 MiB Parallel Upload (--transfers 4)',
    workloadZh: 'Google Drive 4×64 MiB 并行上传（--transfers 4）',
    category: 'gdrive',
    rshipRss: 54.8,
    rcloneRss: 374.5,
    rshipPerf: 'Up to 32.1 MiB/s',
    rshipPerfZh: '最高 32.1 MiB/s',
    rclonePerf: '28.9 MiB/s (64M)',
    rclonePerfZh: '28.9 MiB/s（64M 分片）',
    rssGain: '6.8× less RAM',
    rssGainZh: '内存仅为 1/6.8',
    speedGain: '1.11× faster',
    speedGainZh: '快 1.11 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 90,
  },
  {
    workload: 'GDrive 128 MiB Single Upload',
    workloadZh: 'Google Drive 128 MiB 单文件上传',
    category: 'gdrive',
    rshipRss: 29.4,
    rcloneRss: 132.5,
    rshipPerf: 'Up to 27.6 MiB/s',
    rshipPerfZh: '最高 27.6 MiB/s',
    rclonePerf: '23.2 MiB/s (64M)',
    rclonePerfZh: '23.2 MiB/s（64M 分片）',
    rssGain: '4.5× less RAM',
    rssGainZh: '内存仅为 1/4.5',
    speedGain: '1.19× faster',
    speedGainZh: '快 1.19 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 84,
  },
  {
    workload: 'GDrive 64 MiB Crypt Upload (STREAM OAE2)',
    workloadZh: 'Google Drive 64 MiB 加密上传（STREAM OAE2）',
    category: 'gdrive',
    rshipRss: 47.1,
    rcloneRss: 147.9,
    rshipPerf: '11.2–12.1 MiB/s',
    rshipPerfZh: '11.2–12.1 MiB/s',
    rclonePerf: '7.6–8.3 MiB/s (64M)',
    rclonePerfZh: '7.6–8.3 MiB/s（64M 分片）',
    rssGain: '3.1× less RAM',
    rssGainZh: '内存仅为 1/3.1',
    speedGain: 'Up to 1.58× faster',
    speedGainZh: '最高快 1.58 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 68,
  },
  {
    workload: 'GDrive 64 MiB Crypt Download (4-Part OAE2)',
    workloadZh: 'Google Drive 64 MiB 加密下载（4 分片并行解密）',
    category: 'gdrive',
    rshipRss: 45.5,
    rcloneRss: 70.8,
    rshipPerf: '13.0–26.2 MiB/s',
    rshipPerfZh: '13.0–26.2 MiB/s',
    rclonePerf: '9.5–13.4 MiB/s',
    rclonePerfZh: '9.5–13.4 MiB/s',
    rssGain: '1.6× less RAM',
    rssGainZh: '内存仅为 1/1.6',
    speedGain: 'Up to 1.95× faster',
    speedGainZh: '最高快 1.95 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 58,
  },
  {
    workload: 'GDrive 128 MiB 4-Stream Download',
    workloadZh: 'Google Drive 128 MiB 4 线程并行下载',
    category: 'gdrive',
    rshipRss: 31.6,
    rcloneRss: 55.6,
    rshipPerf: 'Up to 77.1 MiB/s',
    rshipPerfZh: '最高 77.1 MiB/s',
    rclonePerf: '14.5–21.1 MiB/s (4-stream)',
    rclonePerfZh: '14.5–21.1 MiB/s（4 线程）',
    rssGain: '1.8× less RAM',
    rssGainZh: '内存仅为 1/1.8',
    speedGain: 'Up to 3.66× faster',
    speedGainZh: '最高快 3.66 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 27,
  },
  {
    workload: 'GDrive Warm Sync (changes.list)',
    workloadZh: 'Google Drive 增量同步（changes.list 缓存）',
    category: 'gdrive',
    rshipRss: 31.1,
    rcloneRss: 52.7,
    rshipPerf: '285–304 ms',
    rshipPerfZh: '285–304 ms',
    rclonePerf: '1,239–1,305 ms',
    rclonePerfZh: '1,239–1,305 ms',
    rssGain: '1.7× less RAM',
    rssGainZh: '内存仅为 1/1.7',
    speedGain: '4.1–4.6× faster',
    speedGainZh: '快 4.1–4.6 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 23,
  },
  {
    workload: '1 GiB Local Copy (NVMe)',
    workloadZh: '本地 1 GiB 单文件拷贝（NVMe）',
    category: 'local',
    rshipRss: 17.5,
    rcloneRss: 64.7,
    rshipPerf: '905 ms (1,131 MiB/s)',
    rshipPerfZh: '905 ms（1,131 MiB/s）',
    rclonePerf: '1,323 ms (774 MiB/s)',
    rclonePerfZh: '1,323 ms（774 MiB/s）',
    rssGain: '3.7× less RAM',
    rssGainZh: '内存仅为 1/3.7',
    speedGain: '1.46× faster',
    speedGainZh: '快 1.46 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 68,
  },
  {
    workload: '1 GiB OAE2 Crypt Write (Local NVMe)',
    workloadZh: '本地 1 GiB 加密写入（STREAM OAE2）',
    category: 'local',
    rshipRss: 52.9,
    rcloneRss: 79.7,
    rshipPerf: '844 ms (1,214 MiB/s)',
    rshipPerfZh: '844 ms（1,214 MiB/s）',
    rclonePerf: '3,436 ms (298 MiB/s)',
    rclonePerfZh: '3,436 ms（298 MiB/s）',
    rssGain: '1.5× less RAM',
    rssGainZh: '内存仅为 1/1.5',
    speedGain: '4.07× faster',
    speedGainZh: '快 4.07 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 25,
  },
  {
    workload: '5,000-File Warm Sync',
    workloadZh: '本地 5,000 文件二次增量同步',
    category: 'local',
    rshipRss: 26.3,
    rcloneRss: 65.8,
    rshipPerf: '27.6 ms',
    rshipPerfZh: '27.6 ms',
    rclonePerf: '132.0 ms',
    rclonePerfZh: '132.0 ms',
    rssGain: '2.5× less RAM',
    rssGainZh: '内存仅为 1/2.5',
    speedGain: '4.78× faster',
    speedGainZh: '快 4.78 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 21,
  },
  {
    workload: '5,000-File Warm Bisync (--transfers 16)',
    workloadZh: '本地 5,000 文件二次双向同步（--transfers 16）',
    category: 'local',
    rshipRss: 25.3,
    rcloneRss: 58.9,
    rshipPerf: '42.5 ms',
    rshipPerfZh: '42.5 ms',
    rclonePerf: '206.9 ms',
    rclonePerfZh: '206.9 ms',
    rssGain: '2.3× less RAM',
    rssGainZh: '内存仅为 1/2.3',
    speedGain: '4.87× faster',
    speedGainZh: '快 4.87 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 21,
  },
  {
    workload: '5,000-File Read-Only ls -r (Lazy Zero-DB)',
    workloadZh: '本地 5,000 文件只读列举 ls -r（零 DB 开销）',
    category: 'local',
    rshipRss: 15.5,
    rcloneRss: 51.1,
    rshipPerf: '23.7 ms',
    rshipPerfZh: '23.7 ms',
    rclonePerf: '103.4 ms',
    rclonePerfZh: '103.4 ms',
    rssGain: '3.3× less RAM',
    rssGainZh: '内存仅为 1/3.3',
    speedGain: '4.36× faster',
    speedGainZh: '快 4.36 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 23,
  },
  {
    workload: '1 GiB Hardware CRC-32C Hashsum',
    workloadZh: '本地 1 GiB 硬件加速 CRC-32C 校验',
    category: 'local',
    rshipRss: 14.6,
    rcloneRss: 46.7,
    rshipPerf: '230 ms (4.3 GiB/s)',
    rshipPerfZh: '230 ms（4.3 GiB/s）',
    rclonePerf: '306 ms (3.3 GiB/s)',
    rclonePerfZh: '306 ms（3.3 GiB/s）',
    rssGain: '3.2× less RAM',
    rssGainZh: '内存仅为 1/3.2',
    speedGain: '1.33× faster',
    speedGainZh: '快 1.33 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 75,
  },
]

const RAM_LIMITS = [128, 256, 512] as const

export function VpsMemoryLab() {
  const { locale } = useI18n()
  const copy = COPY[locale] ?? COPY.en
  const [category, setCategory] = useState<'gdrive' | 'local'>('gdrive')
  const [metric, setMetric] = useState<'rss' | 'speed'>('rss')
  const [vpsRam, setVpsRam] = useState<128 | 256 | 512>(256)

  const visible = BENCH_ROWS.filter((r) => r.category === category)
  const scaleMax = Math.max(390, vpsRam * 1.15)
  const cliffPct = Math.min(97, (vpsRam / scaleMax) * 100).toFixed(1)

  return (
    <div className="not-prose my-5 overflow-hidden rounded-[10px] border border-[var(--border)] bg-[var(--surface)]">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border)] bg-[var(--chrome)] px-5 py-3.5">
        <div>
          <div className="text-[15px] font-semibold text-[var(--fg)]">{copy.title}</div>
          <div className="text-[13px] text-[var(--muted)]">{copy.subtitle}</div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {metric === 'rss' && (
            <div
              className="inline-flex items-center overflow-hidden rounded-md border border-[var(--border)] bg-[var(--surface)]"
              role="group"
              aria-label={copy.ramBudgetLabel}
            >
              <span className="border-r border-[var(--border)] px-2.5 py-1.5 font-mono text-[11.5px] text-[var(--muted)]">
                {copy.ramBudgetLabel}
              </span>
              {RAM_LIMITS.map((ram) => (
                <button
                  key={ram}
                  type="button"
                  aria-pressed={vpsRam === ram}
                  onClick={() => setVpsRam(ram)}
                  className={`cursor-pointer border-r border-[var(--border)] px-2.5 py-1.5 font-mono text-[12px] last:border-r-0 ${
                    vpsRam === ram
                      ? 'bg-[var(--brand-soft)] font-semibold text-[var(--brand)]'
                      : 'text-[var(--muted)] hover:text-[var(--fg)]'
                  }`}
                >
                  {ram}M
                </button>
              ))}
            </div>
          )}

          <div
            className="inline-flex divide-x divide-[var(--border)] overflow-hidden rounded-md border border-[var(--border)] bg-[var(--surface)]"
            role="group"
            aria-label="Workload category"
          >
            <button
              type="button"
              aria-pressed={category === 'gdrive'}
              onClick={() => setCategory('gdrive')}
              className={`cursor-pointer px-3 py-1.5 font-mono text-[12px] font-medium transition-colors ${
                category === 'gdrive'
                  ? 'bg-[var(--chrome)] font-semibold text-[var(--fg)]'
                  : 'text-[var(--muted)] hover:text-[var(--fg)]'
              }`}
            >
              {copy.catGdrive}
            </button>
            <button
              type="button"
              aria-pressed={category === 'local'}
              onClick={() => setCategory('local')}
              className={`cursor-pointer px-3 py-1.5 font-mono text-[12px] font-medium transition-colors ${
                category === 'local'
                  ? 'bg-[var(--chrome)] font-semibold text-[var(--fg)]'
                  : 'text-[var(--muted)] hover:text-[var(--fg)]'
              }`}
            >
              {copy.catLocal}
            </button>
          </div>

          <div
            className="inline-flex divide-x divide-[var(--border)] overflow-hidden rounded-md border border-[var(--border)] bg-[var(--surface)]"
            role="group"
            aria-label="Comparison metric"
          >
            <button
              type="button"
              aria-pressed={metric === 'rss'}
              onClick={() => setMetric('rss')}
              className={`cursor-pointer px-3 py-1.5 font-mono text-[12px] font-medium transition-colors ${
                metric === 'rss'
                  ? 'bg-[var(--chrome)] font-semibold text-[var(--fg)]'
                  : 'text-[var(--muted)] hover:text-[var(--fg)]'
              }`}
            >
              {copy.metricRss}
            </button>
            <button
              type="button"
              aria-pressed={metric === 'speed'}
              onClick={() => setMetric('speed')}
              className={`cursor-pointer px-3 py-1.5 font-mono text-[12px] font-medium transition-colors ${
                metric === 'speed'
                  ? 'bg-[var(--chrome)] font-semibold text-[var(--fg)]'
                  : 'text-[var(--muted)] hover:text-[var(--fg)]'
              }`}
            >
              {copy.metricSpeed}
            </button>
          </div>
        </div>
      </div>

      {/* Legend strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] px-5 py-2.5 font-mono text-[12px] text-[var(--muted)]">
        <div className="flex items-center gap-4">
          <span className="inline-flex items-center gap-1.5 font-medium text-[var(--fg)]">
            <span className="h-2 w-2 rounded-[2px] bg-[var(--brand)]" />
            {copy.rship}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-[2px] bg-[var(--subtle)]" />
            {copy.rclone}
          </span>
        </div>
        <span>{metric === 'rss' ? copy.legendRss : copy.legendSpeed}</span>
      </div>

      {/* Rows */}
      <div className="divide-y divide-[var(--border)] px-5">
        {visible.map((row) => {
          const isOom = metric === 'rss' && row.rcloneRss > vpsRam
          const isRshipOom = metric === 'rss' && row.rshipRss > vpsRam
          const rshipW =
            metric === 'rss'
              ? `${Math.min(100, Math.max(3, (row.rshipRss / scaleMax) * 100)).toFixed(1)}%`
              : `${row.rshipSpeedPct}%`
          const rcloneW =
            metric === 'rss'
              ? `${Math.min(100, (row.rcloneRss / scaleMax) * 100).toFixed(1)}%`
              : `${row.rcloneSpeedPct}%`

          const isZh = locale === 'zh'
          const workloadLabel = isZh ? row.workloadZh : row.workload
          const rssGainLabel = isZh ? row.rssGainZh : row.rssGain
          const speedGainLabel = isZh ? row.speedGainZh : row.speedGain
          const rshipPerfLabel = isZh ? row.rshipPerfZh : row.rshipPerf
          const rclonePerfLabel = isZh ? row.rclonePerfZh : row.rclonePerf

          return (
            <div key={row.workload} className="py-3.5">
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <span className="text-[14px] font-medium text-[var(--fg)]">{workloadLabel}</span>
                <div className="flex items-center gap-2 font-mono text-[12px]">
                  <span className="rounded border border-[var(--border)] bg-[var(--chrome)] px-2 py-0.5 text-[var(--fg)]">
                    {metric === 'rss' ? rssGainLabel : speedGainLabel}
                  </span>
                  {isOom && (
                    <span className="rounded border border-[var(--err)]/40 bg-[var(--err-soft)] px-2 py-0.5 font-semibold text-[var(--err)]">
                      rclone {copy.oomBadge} {vpsRam} MiB
                    </span>
                  )}
                  {isRshipOom && (
                    <span className="rounded border border-[var(--err)]/40 bg-[var(--err-soft)] px-2 py-0.5 font-semibold text-[var(--err)]">
                      rship (mimalloc) {copy.oomBadge} {vpsRam} MiB
                    </span>
                  )}
                </div>
              </div>

              <div className="flex flex-col gap-1.5 font-mono text-[12px] tabular-nums">
                <div className="grid grid-cols-[56px_1fr_auto] items-center gap-3">
                  <span className="font-semibold text-[var(--fg)]">rship</span>
                  <div className="relative h-2.5 overflow-hidden rounded-[2px] bg-[var(--chrome)]">
                    <div
                      className={`h-full rounded-[2px] transition-all duration-300 ${
                        isRshipOom ? 'bg-[var(--err)] opacity-85' : 'bg-[var(--brand)]'
                      }`}
                      style={{ width: rshipW }}
                    />
                    {metric === 'rss' && (
                      <div
                        className="pointer-events-none absolute inset-y-0 w-[1.5px] bg-[var(--err)]/85"
                        style={{ left: `${cliffPct}%` }}
                      />
                    )}
                  </div>
                  <span
                    className={`min-w-[90px] text-right font-semibold ${
                      isRshipOom ? 'text-[var(--err)]' : 'text-[var(--fg)]'
                    }`}
                  >
                    {metric === 'rss' ? `${row.rshipRss.toFixed(1)} MiB` : rshipPerfLabel}
                  </span>
                </div>

                <div className="grid grid-cols-[56px_1fr_auto] items-center gap-3">
                  <span className="text-[var(--muted)]">rclone</span>
                  <div className="relative h-2.5 overflow-hidden rounded-[2px] bg-[var(--chrome)]">
                    <div
                      className={`h-full rounded-[2px] transition-all duration-300 ${
                        isOom ? 'bg-[var(--err)] opacity-85' : 'bg-[var(--subtle)] opacity-60'
                      }`}
                      style={{ width: rcloneW }}
                    />
                    {metric === 'rss' && (
                      <div
                        className="pointer-events-none absolute inset-y-0 w-[1.5px] bg-[var(--err)]/85"
                        style={{ left: `${cliffPct}%` }}
                      />
                    )}
                  </div>
                  <span
                    className={`min-w-[90px] text-right ${
                      isOom ? 'font-semibold text-[var(--err)]' : 'text-[var(--muted)]'
                    }`}
                  >
                    {metric === 'rss' ? `${row.rcloneRss.toFixed(1)} MiB` : rclonePerfLabel}
                  </span>
                </div>
              </div>
            </div>
          )
        })}
      </div>

      {/* Footer notes */}
      <div className="flex flex-col gap-1 border-t border-[var(--border)] bg-[var(--chrome)] px-5 py-3 font-mono text-[12px] text-[var(--muted)]">
        <div>{copy.footSyncDiff}</div>
        <div>{copy.footCrashResume}</div>
      </div>
    </div>
  )
}
