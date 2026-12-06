import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api'
import { Card, ErrorBox, linkCls, Loading, PageTitle } from '../components/ui'
import { formatTime, useLoad, useTitle } from '../hooks'
import type { Overview } from '../types'

type WindowKey = keyof Overview['windows']

const WINDOWS: { key: WindowKey; label: string }[] = [
  { key: '24h', label: '24 hours' },
  { key: '7d', label: '7 days' },
  { key: 'all', label: 'All time' },
]

const btnBase = 'rounded-md border px-3 py-1.5 text-sm font-medium focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500'
const btnOn = 'border-indigo-700 bg-indigo-700 text-white dark:border-indigo-400 dark:bg-indigo-400 dark:text-slate-900'
const btnOff = 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100 dark:hover:bg-slate-800'

function Stat({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <Card>
      <dt className="text-sm text-slate-600 dark:text-slate-400">{label}</dt>
      <dd className={`mt-1 text-3xl font-semibold tabular-nums ${tone}`}>{value}</dd>
    </Card>
  )
}

export default function OverviewPage() {
  useTitle('Overview')
  const { data, error, loading } = useLoad(() => api.overview(), 'overview')
  const [win, setWin] = useState<WindowKey>('24h')

  const counts = data?.windows[win]

  return (
    <>
      <PageTitle>Overview</PageTitle>
      {error && <ErrorBox error={error} />}
      {loading && !data && <Loading />}
      {data && counts && (
        <>
          {!data.audit_intact && (
            <div
              role="alert"
              className="mb-4 rounded-lg border border-amber-400 bg-amber-50 p-3 text-amber-950 dark:border-amber-600 dark:bg-amber-950 dark:text-amber-100"
            >
              The audit log failed verification. These counts cover only the entries before the break; run{' '}
              <code className="font-mono">gateway audit -verify</code>.
            </div>
          )}
          <p className="mb-3 text-sm text-slate-600 dark:text-slate-400">
            {data.since
              ? `Counted from the audit log, which starts ${formatTime(data.since)}.`
              : 'The audit log is empty.'}
          </p>
          <div role="group" aria-label="Time window" className="mb-4 flex flex-wrap gap-2">
            {WINDOWS.map((w) => (
              <button
                key={w.key}
                type="button"
                aria-pressed={win === w.key}
                onClick={() => setWin(w.key)}
                className={`${btnBase} ${win === w.key ? btnOn : btnOff}`}
              >
                {w.label}
              </button>
            ))}
          </div>
          <dl className="grid gap-4 sm:grid-cols-3">
            <Stat label="Released" value={counts.released} tone="text-emerald-700 dark:text-emerald-400" />
            <Stat label="Blocked" value={counts.blocked} tone="text-red-700 dark:text-red-400" />
            <Stat label="Held" value={counts.held} tone="text-amber-700 dark:text-amber-400" />
          </dl>
          <dl className="mt-4 grid gap-4 sm:grid-cols-3">
            <Stat label="Approved" value={counts.approved} tone="text-emerald-700 dark:text-emerald-400" />
            <Stat label="Rejected" value={counts.rejected} tone="text-red-700 dark:text-red-400" />
            <Stat label="Expired" value={counts.expired} tone="text-slate-700 dark:text-slate-300" />
          </dl>
          <h2 className="mb-3 mt-8 text-lg font-semibold">Needs attention</h2>
          <dl className="grid gap-4 sm:grid-cols-2">
            <Card>
              <dt className="text-sm text-slate-600 dark:text-slate-400">Held, awaiting review</dt>
              <dd className="mt-1 text-3xl font-semibold tabular-nums">{data.held_pending}</dd>
              <dd className="mt-2">
                <Link to="/holds" className={linkCls}>
                  Review held pushes
                </Link>
              </dd>
            </Card>
            <Card>
              <dt className="text-sm text-slate-600 dark:text-slate-400">Approved, pending forwarding</dt>
              <dd className="mt-1 text-3xl font-semibold tabular-nums">{data.forward_pending}</dd>
              <dd className="mt-2">
                <Link to="/audit" className={linkCls}>
                  View audit log
                </Link>
              </dd>
            </Card>
          </dl>
        </>
      )}
    </>
  )
}
