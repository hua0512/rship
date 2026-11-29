import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { ArrowRight, Check, Copy } from 'lucide-react'
import { APP_VERSION } from '../generated/version'
import { useCopyToClipboard } from '../hooks/useCopyToClipboard'
import { localizePath, useI18n } from '../i18n/context'
import { preloadRoute } from '../lib/preload'
import { HeroTerminal } from '../components/HeroTerminal'

const INSTALL_CMD_UNIX = 'curl -fsSL https://hua0512.github.io/rship/install.sh | sh'
const INSTALL_CMD_WIN = 'irm https://hua0512.github.io/rship/install.ps1 | iex'

export function HomePage() {
  const { locale, t } = useI18n()
  const { copied, copy, reset } = useCopyToClipboard()
  const [installPlatform, setInstallPlatform] = useState<'unix' | 'win'>('unix')

  useEffect(() => {
    if (typeof navigator !== 'undefined' && /Windows/i.test(navigator.userAgent)) {
      setInstallPlatform('win')
    }
  }, [])

  const startTo = localizePath('/guide/getting-started', locale)
  const migrateTo = localizePath('/guide/migration', locale)
  const privacyTo = localizePath('/privacy', locale)
  const benchmarksTo = localizePath('/benchmarks/', locale)
  const sdkTo = localizePath('/sdk/embedding', locale)
  const installCmd = installPlatform === 'win' ? INSTALL_CMD_WIN : INSTALL_CMD_UNIX

  const selectPlatform = (next: 'unix' | 'win') => {
    setInstallPlatform(next)
    reset()
  }

  return (
    <div className="mx-auto max-w-[1120px] px-5 pb-20 pt-6 sm:px-8 xl:max-w-[1200px] 2xl:max-w-[1280px]">
      <main id="main-content" tabIndex={-1} className="outline-none">
      {/* Spacious, Confident Hero */}
      <section className="grid grid-cols-1 items-center gap-10 py-12 sm:py-16 md:grid-cols-[minmax(0,1fr)_210px] lg:grid-cols-[minmax(0,1fr)_240px]">
        <div className="min-w-0">
          <div className="mb-5 inline-flex items-center gap-2 font-mono text-[12px] font-medium uppercase tracking-[0.08em] text-[var(--muted)]">
            <span className="h-2 w-2 rounded-full bg-[var(--brand)]" />
            {t.home.overline}
          </div>

          <h1 className="m-0 mb-5 text-[38px] leading-[1.08] font-semibold tracking-[-0.04em] text-[var(--fg)] sm:text-[48px] lg:text-[54px] 2xl:text-[58px]">
            {t.home.titlePrimary}
            <span className="block font-medium text-[var(--muted)]">{t.home.titleMuted}</span>
          </h1>

          <p className="m-0 mb-8 max-w-[600px] text-[16px] leading-[1.68] text-[var(--muted)] sm:text-[17.5px] lg:text-[18px]">
            {t.home.lead}
          </p>

          <div className="flex flex-wrap items-center gap-3">
            <Link
              to={startTo}
              onMouseEnter={() => void preloadRoute(startTo)}
              onFocus={() => void preloadRoute(startTo)}
              className="inline-flex h-11 shrink-0 items-center gap-2 rounded-[8px] bg-[var(--brand-bg)] px-5 text-[14.5px] font-semibold tracking-[-0.01em] text-white no-underline transition-opacity hover:opacity-90"
            >
              {t.home.ctaGetStarted}
              <ArrowRight size={16} />
            </Link>

            <div className="inline-flex h-11 max-w-full min-w-0 items-center overflow-hidden rounded-[8px] border border-[var(--border)] bg-[var(--surface)] transition-colors hover:border-[var(--border-strong)]">
              <div
                className="flex h-full shrink-0 items-center border-r border-[var(--border)] bg-[var(--chrome)]/55 p-1 font-mono text-[12px]"
                role="group"
                aria-label="Installer OS"
              >
                <button
                  type="button"
                  aria-pressed={installPlatform === 'unix'}
                  onClick={() => selectPlatform('unix')}
                  className={`h-full cursor-pointer rounded-[5px] px-2.5 transition-colors ${
                    installPlatform === 'unix'
                      ? 'bg-[var(--surface)] font-semibold text-[var(--fg)]'
                      : 'text-[var(--muted)] hover:text-[var(--fg)]'
                  }`}
                >
                  {t.home.installLabelUnix}
                </button>
                <button
                  type="button"
                  aria-pressed={installPlatform === 'win'}
                  onClick={() => selectPlatform('win')}
                  className={`h-full cursor-pointer rounded-[5px] px-2.5 transition-colors ${
                    installPlatform === 'win'
                      ? 'bg-[var(--surface)] font-semibold text-[var(--fg)]'
                      : 'text-[var(--muted)] hover:text-[var(--fg)]'
                  }`}
                >
                  {t.home.installLabelWindows}
                </button>
              </div>

              <button
                type="button"
                onClick={() => void copy(installCmd)}
                className="flex h-full min-w-0 cursor-pointer items-center gap-2.5 px-3.5 font-mono text-[13px] text-[var(--muted)]"
                aria-label={`${t.home.ctaCopy}: ${installCmd}`}
              >
                <span className="shrink-0 text-[var(--brand)]">
                  {installPlatform === 'win' ? '>' : '$'}
                </span>
                <span className="truncate text-[var(--fg)]">{installCmd}</span>
                <span className="inline-flex shrink-0 items-center text-[var(--muted)]">
                  {copied ? <Check size={15} className="text-[var(--ok)]" /> : <Copy size={15} />}
                </span>
              </button>
            </div>
          </div>

          <div className="mt-4 text-[14px] text-[var(--muted)]">
            {t.home.migrateHintPrefix}{' '}
            <Link
              to={migrateTo}
              onMouseEnter={() => void preloadRoute(migrateTo)}
              onFocus={() => void preloadRoute(migrateTo)}
              className="font-medium text-[var(--fg)] no-underline underline-offset-4 hover:text-[var(--brand)] hover:underline"
            >
              {t.home.migrateHintLink} →
            </Link>
          </div>
        </div>

        {/* Quiet architectural wireframe hull schematic */}
        <div className="hidden justify-end select-none md:flex" aria-hidden="true">
          <svg
            className="h-auto w-[204px] lg:w-[236px]"
            viewBox="0 0 172 152"
            fill="none"
          >
            <line
              x1="8"
              y1="24"
              x2="164"
              y2="24"
              stroke="currentColor"
              strokeOpacity="0.10"
              strokeDasharray="2 4"
            />
            <line
              x1="8"
              y1="76"
              x2="164"
              y2="76"
              stroke="currentColor"
              strokeOpacity="0.10"
              strokeDasharray="2 4"
            />
            <line
              x1="8"
              y1="128"
              x2="164"
              y2="128"
              stroke="currentColor"
              strokeOpacity="0.10"
              strokeDasharray="2 4"
            />
            <line x1="36" y1="8" x2="36" y2="144" stroke="currentColor" strokeOpacity="0.08" />
            <line x1="136" y1="8" x2="136" y2="144" stroke="currentColor" strokeOpacity="0.08" />
            <path
              d="M62 32H112L103 52H53L62 32Z"
              stroke="currentColor"
              strokeOpacity="0.30"
              strokeWidth="1.2"
            />
            <path
              d="M44 60H77L69 78H36L44 60Z"
              stroke="currentColor"
              strokeOpacity="0.20"
              strokeWidth="1.2"
            />
            <path
              d="M88 60H130L122 78H80L88 60Z"
              stroke="currentColor"
              strokeOpacity="0.36"
              strokeWidth="1.2"
            />
            <path
              d="M24 88H148L130 122H42L24 88Z"
              stroke="#FF5E1A"
              strokeWidth="1.5"
              fill="rgba(255,94,26,0.06)"
            />
            <circle cx="148" cy="88" r="2.5" fill="#FF5E1A" />
          </svg>
        </div>
      </section>

      {/* Single Quiet Terminal Centerpiece */}
      <div className="mb-11">
        <HeroTerminal />
      </div>

      {/* Quiet 4-Column Hairline Capability Grid */}
      <section className="grid grid-cols-1 border-y border-[var(--border)] sm:grid-cols-2 lg:grid-cols-4">
        {t.home.capabilities.map((cap, idx) => {
          const capTo = localizePath(cap.to, locale)
          return (
            <Link
              key={cap.index}
              to={capTo}
              onMouseEnter={() => void preloadRoute(capTo)}
              onFocus={() => void preloadRoute(capTo)}
              className={`group flex flex-col gap-2 border-b border-[var(--border)] py-7 no-underline transition-colors sm:pr-6 lg:border-b-0 ${
                idx < 3 ? 'lg:mr-6 lg:border-r' : ''
              } ${idx % 2 === 0 ? 'sm:mr-6 sm:border-r lg:mr-6' : 'sm:border-r-0 lg:border-r'} ${
                idx === 3 ? 'border-b-0 lg:border-r-0' : ''
              } ${idx === 2 ? 'sm:border-b-0' : ''}`}
            >
              <span className="font-mono text-[11.5px] font-semibold text-[var(--brand)]">
                {cap.index}
              </span>
              <span className="text-[15.5px] font-semibold tracking-[-0.015em] text-[var(--fg)] group-hover:text-[var(--brand)]">
                {cap.title}
              </span>
              <span className="text-[14px] leading-[1.62] text-[var(--muted)]">
                {cap.desc}
              </span>
            </Link>
          )
        })}
      </section>
      </main>

      {/* Understated Ecosystem Footer */}
      <footer className="flex flex-col gap-3.5 pt-7">
        <div className="font-mono text-[12.5px] leading-[1.65] text-[var(--subtle)]">
          <strong className="font-medium text-[var(--muted)]">{t.home.backendsLabel}</strong>{' '}
          {t.home.backendsList}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 font-mono text-[12.5px] text-[var(--subtle)]">
            <span>
              {t.home.licenseNote} · v{APP_VERSION}
            </span>
            <span>·</span>
            <Link
              to={privacyTo}
              onMouseEnter={() => void preloadRoute(privacyTo)}
              onFocus={() => void preloadRoute(privacyTo)}
              className="text-[var(--muted)] no-underline hover:text-[var(--fg)]"
            >
              {t.home.linkPrivacy}
            </Link>
            <span>·</span>
            <a
              href="https://github.com/hua0512/rship/releases"
              target="_blank"
              rel="noreferrer"
              className="text-[var(--muted)] no-underline hover:text-[var(--fg)]"
            >
              {t.home.linkReleases}
            </a>
            <span>·</span>
            <a
              href="https://github.com/hua0512/rship/issues"
              target="_blank"
              rel="noreferrer"
              className="text-[var(--muted)] no-underline hover:text-[var(--fg)]"
            >
              {t.home.linkIssues}
            </a>
          </div>

          <div className="flex items-center gap-6 font-mono text-[12.5px]">
            <Link
              to={benchmarksTo}
              onMouseEnter={() => void preloadRoute(benchmarksTo)}
              onFocus={() => void preloadRoute(benchmarksTo)}
              className="border-b border-[var(--border-strong)] pb-0.5 font-medium text-[var(--fg)] no-underline transition-colors hover:border-[var(--brand)] hover:text-[var(--brand)]"
            >
              {t.home.linkBenchmarks} →
            </Link>
            <Link
              to={sdkTo}
              onMouseEnter={() => void preloadRoute(sdkTo)}
              onFocus={() => void preloadRoute(sdkTo)}
              className="border-b border-[var(--border-strong)] pb-0.5 font-medium text-[var(--fg)] no-underline transition-colors hover:border-[var(--brand)] hover:text-[var(--brand)]"
            >
              {t.home.linkSdk} →
            </Link>
          </div>
        </div>
      </footer>
    </div>
  )
}
