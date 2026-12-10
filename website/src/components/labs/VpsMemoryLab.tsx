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
  footGdrive: string
  footLocal: string
  footNote: string
}

const COPY: Record<Locale, VpsLabCopy> = {
  en: {
    rship: 'rship 0.1.2',
    rclone: 'rclone v1.76.1',
    title: 'VPS Memory Cliff Simulator',
    subtitle: 'Pick your container RAM ceiling to see which engine triggers the Linux OOM Killer.',
    ramBudgetLabel: 'VPS RAM Limit',
    catGdrive: 'Live Google Drive (1 Gbps)',
    catLocal: 'Local Linux (NVMe)',
    metricRss: 'Peak RSS',
    metricSpeed: 'Speed',
    legendRss: 'Lower bar = less RAM · Dashed line marks VPS OOM threshold',
    legendSpeed: 'Longer bar = faster · the faster tool fills the bar',
    oomBadge: 'OOM @',
    footGdrive:
      'Debian 13 VPS, 4 vCPU, 1 Gbps. Median of 1, 2 or 5 runs per workload, run by hand; uploads MD5-checked against Drive, downloads against the source.',
    footLocal:
      '16-core Linux, ext4 on NVMe, warm page cache, median of 3 runs. rship flushes every copied file by default (--fsync batch), rclone does not; with --fsync never rship copied the 5,000 small files in 0.21 s.',
    footNote: 'Measured 2026-12-10. rship peaked under 64 MiB RSS in every workload shown.',
  },
  zh: {
    rship: 'rship 0.1.2',
    rclone: 'rclone v1.76.1',
    title: 'VPS 内存阈值对比',
    subtitle: '切换容器或 VPS 内存上限，看看在不同负载下谁会先触发 Linux OOM Killer。',
    ramBudgetLabel: 'VPS 内存上限',
    catGdrive: '真实 Google Drive（1 Gbps）',
    catLocal: '本地 Linux（NVMe）',
    metricRss: '峰值内存 (RSS)',
    metricSpeed: '速度',
    legendRss: '柱条越短越省内存 · 红色竖线表示 VPS 内存上限',
    legendSpeed: '柱条越长越快 · 较快的一方为满格',
    oomBadge: '超出上限 @',
    footGdrive:
      'Debian 13 VPS，4 vCPU，1 Gbps。每个场景手动运行 1、2 或 5 次取中位数；上传结果与 Drive 上的 MD5 核对，下载结果与源文件核对。',
    footLocal:
      '16 核 Linux，NVMe 上的 ext4，页缓存已预热，取 3 次运行的中位数。rship 默认把每个复制的文件刷入磁盘（--fsync batch），rclone 不刷盘；改用 --fsync never 后，rship 复制这 5,000 个小文件只需 0.21 秒。',
    footNote: '测于 2026-12-10。图中所有场景 rship 的峰值 RSS 均低于 64 MiB。',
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

// rship 0.1.2 vs rclone v1.76.1, measured 2026-12-10 (the tables on the benchmarks page).
// RSS in MiB as measured. Speed bars: the faster tool is 100, the other is scaled by the
// ratio of the two figures. Ratios are not given where a time is under 0.1 s.
const BENCH_ROWS: BenchRow[] = [
  {
    workload: '128 MiB single upload',
    workloadZh: '128 MiB 单文件上传',
    category: 'gdrive',
    rshipRss: 28,
    rcloneRss: 95,
    rshipPerf: '17.6 MiB/s',
    rshipPerfZh: '17.6 MiB/s',
    rclonePerf: '13.3 MiB/s (8M chunks)',
    rclonePerfZh: '13.3 MiB/s（8M 分片）',
    rssGain: '3.4× less RAM',
    rssGainZh: '内存为 rclone 的 1/3.4',
    speedGain: 'rship 1.3× faster',
    speedGainZh: 'rship 快 1.3 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 76,
  },
  {
    workload: '128 MiB download',
    workloadZh: '128 MiB 下载',
    category: 'gdrive',
    rshipRss: 32,
    rcloneRss: 72,
    rshipPerf: '44.2 MiB/s',
    rshipPerfZh: '44.2 MiB/s',
    rclonePerf: '20.8 MiB/s (4 streams)',
    rclonePerfZh: '20.8 MiB/s（4 线程）',
    rssGain: '2.3× less RAM',
    rssGainZh: '内存为 rclone 的 1/2.3',
    speedGain: 'rship 2.1× faster',
    speedGainZh: 'rship 快 2.1 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 47,
  },
  {
    workload: '4 × 64 MiB upload (--transfers 4)',
    workloadZh: '4 × 64 MiB 上传（--transfers 4）',
    category: 'gdrive',
    rshipRss: 39,
    rcloneRss: 172,
    rshipPerf: '42.6 MiB/s',
    rshipPerfZh: '42.6 MiB/s',
    rclonePerf: '29.6 MiB/s (8M chunks)',
    rclonePerfZh: '29.6 MiB/s（8M 分片）',
    rssGain: '4.4× less RAM',
    rssGainZh: '内存为 rclone 的 1/4.4',
    speedGain: 'rship 1.4× faster',
    speedGainZh: 'rship 快 1.4 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 69,
  },
  {
    workload: '64 MiB vault upload',
    workloadZh: '64 MiB 加密库上传',
    category: 'gdrive',
    rshipRss: 56,
    rcloneRss: 139,
    rshipPerf: '10.3 MiB/s',
    rshipPerfZh: '10.3 MiB/s',
    rclonePerf: '8.9 MiB/s (64M chunks)',
    rclonePerfZh: '8.9 MiB/s（64M 分片）',
    rssGain: '2.5× less RAM',
    rssGainZh: '内存为 rclone 的 1/2.5',
    speedGain: 'rship 1.2× faster',
    speedGainZh: 'rship 快 1.2 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 86,
  },
  {
    workload: '64 MiB vault download',
    workloadZh: '64 MiB 加密库下载',
    category: 'gdrive',
    rshipRss: 56,
    rcloneRss: 98,
    rshipPerf: '15.4 MiB/s',
    rshipPerfZh: '15.4 MiB/s',
    rclonePerf: '14.7 MiB/s',
    rclonePerfZh: '14.7 MiB/s',
    rssGain: '1.8× less RAM',
    rssGainZh: '内存为 rclone 的 1/1.8',
    speedGain: 'about even',
    speedGainZh: '基本持平',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 95,
  },
  {
    workload: '1.3 GiB in 2 files (128M chunks, 4 transfers)',
    workloadZh: '2 个文件共 1.3 GiB（128M 分片，4 路并发）',
    category: 'gdrive',
    rshipRss: 34,
    rcloneRss: 623,
    rshipPerf: '51.0 MiB/s',
    rshipPerfZh: '51.0 MiB/s',
    rclonePerf: '51.1 MiB/s',
    rclonePerfZh: '51.1 MiB/s',
    rssGain: '18.3× less RAM',
    rssGainZh: '内存为 rclone 的 1/18.3',
    speedGain: 'about even',
    speedGainZh: '基本持平',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 100,
  },
  {
    workload: '1.3 GiB download',
    workloadZh: '1.3 GiB 下载',
    category: 'gdrive',
    rshipRss: 47,
    rcloneRss: 72,
    rshipPerf: '128.5 MiB/s',
    rshipPerfZh: '128.5 MiB/s',
    rclonePerf: '126.0 MiB/s (4 streams)',
    rclonePerfZh: '126.0 MiB/s（4 线程）',
    rssGain: '1.5× less RAM',
    rssGainZh: '内存为 rclone 的 1/1.5',
    speedGain: 'about even',
    speedGainZh: '基本持平',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 98,
  },
  {
    workload: '300 × 100 KB upload (4 transfers)',
    workloadZh: '300 × 100 KB 上传（4 路并发）',
    category: 'gdrive',
    rshipRss: 27,
    rcloneRss: 73,
    rshipPerf: '132.1 s',
    rshipPerfZh: '132.1 秒',
    rclonePerf: '130.5 s',
    rclonePerfZh: '130.5 秒',
    rssGain: '2.7× less RAM',
    rssGainZh: '内存为 rclone 的 1/2.7',
    speedGain: 'about even',
    speedGainZh: '基本持平',
    rshipSpeedPct: 99,
    rcloneSpeedPct: 100,
  },
  {
    workload: '300 × 100 KB upload (16 transfers)',
    workloadZh: '300 × 100 KB 上传（16 路并发）',
    category: 'gdrive',
    rshipRss: 29,
    rcloneRss: 78,
    rshipPerf: '41.7 s',
    rshipPerfZh: '41.7 秒',
    rclonePerf: '55.0 s',
    rclonePerfZh: '55.0 秒',
    rssGain: '2.7× less RAM',
    rssGainZh: '内存为 rclone 的 1/2.7',
    speedGain: 'rship 1.3× faster',
    speedGainZh: 'rship 快 1.3 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 76,
  },
  {
    workload: '300 × 100 KB download (4 transfers)',
    workloadZh: '300 × 100 KB 下载（4 路并发）',
    category: 'gdrive',
    rshipRss: 30,
    rcloneRss: 73,
    rshipPerf: '52.1 s',
    rshipPerfZh: '52.1 秒',
    rclonePerf: '55.1 s',
    rclonePerfZh: '55.1 秒',
    rssGain: '2.4× less RAM',
    rssGainZh: '内存为 rclone 的 1/2.4',
    speedGain: 'about even',
    speedGainZh: '基本持平',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 95,
  },
  {
    workload: 'Warm sync, 300 files, nothing to do',
    workloadZh: '二次同步，300 个文件，无需传输',
    category: 'gdrive',
    rshipRss: 25,
    rcloneRss: 72,
    rshipPerf: '1.48 s',
    rshipPerfZh: '1.48 秒',
    rclonePerf: '1.84 s',
    rclonePerfZh: '1.84 秒',
    rssGain: '2.9× less RAM',
    rssGainZh: '内存为 rclone 的 1/2.9',
    speedGain: 'rship 1.2× faster',
    speedGainZh: 'rship 快 1.2 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 80,
  },
  {
    workload: '1 GiB file copy',
    workloadZh: '1 GiB 文件拷贝',
    category: 'local',
    rshipRss: 19,
    rcloneRss: 83,
    rshipPerf: '1.31 s',
    rshipPerfZh: '1.31 秒',
    rclonePerf: '1.88 s',
    rclonePerfZh: '1.88 秒',
    rssGain: '4.4× less RAM',
    rssGainZh: '内存为 rclone 的 1/4.4',
    speedGain: 'rship 1.4× faster',
    speedGainZh: 'rship 快 1.4 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 70,
  },
  {
    workload: '1 GiB MD5 (hashsum md5 / md5sum)',
    workloadZh: '1 GiB 计算 MD5（hashsum md5 / md5sum）',
    category: 'local',
    rshipRss: 14,
    rcloneRss: 68,
    rshipPerf: '2.22 s',
    rshipPerfZh: '2.22 秒',
    rclonePerf: '1.75 s',
    rclonePerfZh: '1.75 秒',
    rssGain: '4.9× less RAM',
    rssGainZh: '内存为 rclone 的 1/4.9',
    speedGain: 'rclone 1.3× faster',
    speedGainZh: 'rclone 快 1.3 倍',
    rshipSpeedPct: 79,
    rcloneSpeedPct: 100,
  },
  {
    workload: '1 GiB vault write (encrypt)',
    workloadZh: '1 GiB 写入加密库（加密）',
    category: 'local',
    rshipRss: 47,
    rcloneRss: 100,
    rshipPerf: '1.27 s',
    rshipPerfZh: '1.27 秒',
    rclonePerf: '5.44 s',
    rclonePerfZh: '5.44 秒',
    rssGain: '2.1× less RAM',
    rssGainZh: '内存为 rclone 的 1/2.1',
    speedGain: 'rship 4.3× faster',
    speedGainZh: 'rship 快 4.3 倍',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 23,
  },
  {
    workload: '1 GiB vault read (decrypt)',
    workloadZh: '1 GiB 读取加密库（解密）',
    category: 'local',
    rshipRss: 47,
    rcloneRss: 85,
    rshipPerf: '1.40 s',
    rshipPerfZh: '1.40 秒',
    rclonePerf: '0.56 s',
    rclonePerfZh: '0.56 秒',
    rssGain: '1.8× less RAM',
    rssGainZh: '内存为 rclone 的 1/1.8',
    speedGain: 'rclone 2.5× faster',
    speedGainZh: 'rclone 快 2.5 倍',
    rshipSpeedPct: 40,
    rcloneSpeedPct: 100,
  },
  {
    workload: '5,000 × 2 KiB copy (--transfers 16)',
    workloadZh: '5,000 × 2 KiB 拷贝（--transfers 16）',
    category: 'local',
    rshipRss: 31,
    rcloneRss: 80,
    rshipPerf: '0.59 s',
    rshipPerfZh: '0.59 秒',
    rclonePerf: '0.32 s',
    rclonePerfZh: '0.32 秒',
    rssGain: '2.6× less RAM',
    rssGainZh: '内存为 rclone 的 1/2.6',
    speedGain: 'rclone 1.8× faster',
    speedGainZh: 'rclone 快 1.8 倍',
    rshipSpeedPct: 54,
    rcloneSpeedPct: 100,
  },
  {
    workload: '5,000-file warm sync',
    workloadZh: '5,000 个文件二次同步',
    category: 'local',
    rshipRss: 23,
    rcloneRss: 80,
    rshipPerf: '0.02 s',
    rshipPerfZh: '0.02 秒',
    rclonePerf: '0.12 s',
    rclonePerfZh: '0.12 秒',
    rssGain: '3.5× less RAM',
    rssGainZh: '内存为 rclone 的 1/3.5',
    speedGain: 'rship faster',
    speedGainZh: 'rship 更快',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 17,
  },
  {
    workload: '5,000-file check',
    workloadZh: '5,000 个文件 check',
    category: 'local',
    rshipRss: 21,
    rcloneRss: 85,
    rshipPerf: '0.07 s',
    rshipPerfZh: '0.07 秒',
    rclonePerf: '0.18 s',
    rclonePerfZh: '0.18 秒',
    rssGain: '4.0× less RAM',
    rssGainZh: '内存为 rclone 的 1/4.0',
    speedGain: 'rship faster',
    speedGainZh: 'rship 更快',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 39,
  },
  {
    workload: '5,000-file recursive listing (ls -r / lsf -R)',
    workloadZh: '5,000 个文件递归列举（ls -r / lsf -R）',
    category: 'local',
    rshipRss: 13,
    rcloneRss: 71,
    rshipPerf: '0.01 s',
    rshipPerfZh: '0.01 秒',
    rclonePerf: '0.05 s',
    rclonePerfZh: '0.05 秒',
    rssGain: '5.5× less RAM',
    rssGainZh: '内存为 rclone 的 1/5.5',
    speedGain: 'rship faster',
    speedGainZh: 'rship 更快',
    rshipSpeedPct: 100,
    rcloneSpeedPct: 20,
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
  const peakRss = Math.max(...visible.map((r) => Math.max(r.rshipRss, r.rcloneRss)))
  const scaleMax = Math.max(peakRss, vpsRam) * 1.15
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
                    {metric === 'rss' ? `${row.rshipRss} MiB` : rshipPerfLabel}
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
                    {metric === 'rss' ? `${row.rcloneRss} MiB` : rclonePerfLabel}
                  </span>
                </div>
              </div>
            </div>
          )
        })}
      </div>

      {/* Footer notes */}
      <div className="flex flex-col gap-1 border-t border-[var(--border)] bg-[var(--chrome)] px-5 py-3 font-mono text-[12px] text-[var(--muted)]">
        <div>{category === 'gdrive' ? copy.footGdrive : copy.footLocal}</div>
        <div>{copy.footNote}</div>
      </div>
    </div>
  )
}
