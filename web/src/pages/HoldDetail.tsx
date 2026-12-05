import { useId, useState } from 'react'
import { Link, useParams } from 'react-router'
import { api, ApiError } from '../api'
import { useAuth } from '../auth'
import { Card, ErrorBox, linkCls, Loading, PageTitle, SeverityBadge, tableWrap, td, th, VerificationBadge } from '../components/ui'
import { formatTime, useLoad, useTitle } from '../hooks'
import type { HoldDetail as Hold } from '../types'

type Decision = 'approve' | 'reject' | 'expire'

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-slate-600 dark:text-slate-400">{label}</dt>
      <dd className="mt-0.5 break-words">{children}</dd>
    </div>
  )
}

function DecisionPanel({ hold, onDone }: { hold: Hold; onDone: () => void }) {
  const { session, expire } = useAuth()
  const [comment, setComment] = useState('')
  const [confirming, setConfirming] = useState<Decision | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  const id = useId()

  const note = comment.trim()
  const canDecide = note !== '' && !busy

  async function submit(kind: Decision) {
    if (!session || note === '') return
    setBusy(true)
    setError(null)
    try {
      const res =
        kind === 'approve'
          ? await api.approve(hold.id, note, session.csrf_token)
          : kind === 'reject'
            ? await api.reject(hold.id, note, session.csrf_token)
            : await api.expire(hold.id, note, session.csrf_token)
      // 202 "queued" is not "forwarded": say only what the server promised.
      if (kind === 'approve' && res.status === 'queued') {
        setMessage('Approved — queued for forwarding')
      } else {
        setMessage(res.message)
      }
      setConfirming(null)
      setComment('')
      onDone()
    } catch (e) {
      const err = e instanceof ApiError ? e : new ApiError(0, 'Unexpected error.')
      if (err.status === 401) expire()
      else if (err.status === 403) setError('This token lacks the review scope.')
      else if (err.code === 'note_contains_secret') {
        // Do not keep the refused credential on this page: the server's
        // message names the rule and a masked excerpt; the note is dropped.
        setComment('')
        setError(`${err.message}. The note was cleared so the credential is not kept on this page.`)
      } else setError(err.message)
      setConfirming(null)
    } finally {
      setBusy(false)
    }
  }

  const resolved = hold.state !== 'pending'

  return (
    <section aria-labelledby={`${id}-h`} className="mt-8">
      <h2 id={`${id}-h`} className="mb-3 text-lg font-semibold">Decision</h2>
      {message && (
        <p role="status" className="mb-3 rounded-lg border border-emerald-300 bg-emerald-50 p-3 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-100">
          {message}
        </p>
      )}
      {error && <div className="mb-3"><ErrorBox error={error} /></div>}
      {resolved ? (
        <p className="text-slate-700 dark:text-slate-300">
          This hold is {hold.state}
          {hold.resolved_by ? ` (by ${hold.resolved_by})` : ''}; no further decision is needed.
        </p>
      ) : (
        <Card>
          <label htmlFor={`${id}-c`} className="mb-1 block text-sm font-medium">
            Comment <span className="text-red-700 dark:text-red-400">(required)</span>
          </label>
          <textarea
            id={`${id}-c`}
            value={comment}
            onChange={(e) => setComment(e.target.value)}
            rows={3}
            maxLength={2000}
            required
            aria-required="true"
            disabled={busy}
            className="w-full rounded border border-slate-300 bg-white px-3 py-2 dark:border-slate-600 dark:bg-slate-950"
          />
          <div className="mt-3 flex flex-wrap gap-3">
            <button
              type="button"
              disabled={!canDecide}
              onClick={() => setConfirming('approve')}
              className="rounded bg-emerald-700 px-4 py-2 font-medium text-white hover:bg-emerald-800 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Approve
            </button>
            <button
              type="button"
              disabled={!canDecide}
              onClick={() => setConfirming('reject')}
              className="rounded bg-red-700 px-4 py-2 font-medium text-white hover:bg-red-800 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Reject
            </button>
            <button
              type="button"
              disabled={!canDecide}
              onClick={() => setConfirming('expire')}
              className="rounded bg-slate-600 px-4 py-2 font-medium text-white hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Expire
            </button>
          </div>
          {confirming && (
            <div role="alertdialog" aria-labelledby={`${id}-ch`} className="mt-4 rounded-lg border border-amber-400 bg-amber-50 p-4 text-amber-950 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-50">
              <p id={`${id}-ch`} className="font-medium">
                {confirming === 'approve'
                  ? 'Approve this push? It will be queued for forwarding to the upstream repository.'
                  : confirming === 'reject'
                    ? 'Reject this push? It will not be forwarded.'
                    : 'Expire this push? It will not be forwarded, and its quarantine copy will be deleted.'}
              </p>
              <p className="mt-1 whitespace-pre-wrap break-words text-sm">Comment: {note}</p>
              <div className="mt-3 flex gap-3">
                <button
                  type="button"
                  autoFocus
                  disabled={busy}
                  onClick={() => submit(confirming)}
                  className="rounded bg-indigo-700 px-4 py-2 font-medium text-white hover:bg-indigo-800 disabled:opacity-50"
                >
                  {busy ? 'Working…' : `Confirm ${confirming}`}
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => setConfirming(null)}
                  className="rounded border border-slate-400 px-4 py-2 hover:bg-white/50 dark:hover:bg-black/20"
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
        </Card>
      )}
    </section>
  )
}

export default function HoldDetail() {
  const { id = '' } = useParams()
  const { data: hold, error, loading, reload } = useLoad(() => api.hold(id), `hold:${id}`)
  useTitle(hold ? `Hold ${hold.repo}` : 'Held push')

  return (
    <>
      <p className="mb-2 text-sm">
        <Link to="/holds" className={linkCls}>← Held pushes</Link>
      </p>
      {error && (
        <ErrorBox error={error.status === 404 ? 'This hold was not found, or you cannot access its repository.' : error} />
      )}
      {loading && !hold && <Loading />}
      {hold && (
        <>
          <PageTitle>{hold.repo}</PageTitle>
          <Card>
            <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <Field label="Ref"><span className="font-mono">{hold.ref}</span></Field>
              <Field label="Pusher">{hold.pusher}</Field>
              <Field label="State"><strong>{hold.state}</strong></Field>
              <Field label="Age"><span title={formatTime(hold.created_at)}>{hold.age}</span></Field>
              <Field label="Expires">{formatTime(hold.expires_at)}</Field>
              <Field label="Revisions">
                <span className="font-mono text-xs">{hold.old_rev.slice(0, 12)} → {hold.new_rev.slice(0, 12)}</span>
              </Field>
              {hold.resolved_by && <Field label="Resolved by">{hold.resolved_by}</Field>}
              {hold.resolution_note && (
                <Field label="Resolution note"><span className="whitespace-pre-wrap">{hold.resolution_note}</span></Field>
              )}
            </dl>
          </Card>

          <h2 className="mb-3 mt-8 text-lg font-semibold">Why it was held</h2>
          {hold.reasons.length === 0 ? (
            <p className="text-slate-600 dark:text-slate-400">No reasons recorded.</p>
          ) : (
            <ul className="list-disc space-y-1 pl-6">
              {hold.reasons.map((r, i) => (
                <li key={i} className="font-mono text-sm">{r}</li>
              ))}
            </ul>
          )}

          <h2 className="mb-3 mt-8 text-lg font-semibold">Commits ({hold.commits.length})</h2>
          {hold.commits.length === 0 ? (
            <p className="text-slate-600 dark:text-slate-400">No commits listed.</p>
          ) : (
            <div className={tableWrap}>
              <table className="w-full text-sm">
                <thead className="border-b border-slate-200 dark:border-slate-700">
                  <tr>
                    <th scope="col" className={th}>Commit</th>
                    <th scope="col" className={th}>Author</th>
                    <th scope="col" className={th}>Date</th>
                    <th scope="col" className={th}>Subject</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {hold.commits.map((c) => (
                    <tr key={c.sha}>
                      <td className={`${td} font-mono`} title={c.sha}>{c.short}</td>
                      <td className={td}>{c.author}</td>
                      <td className={`${td} whitespace-nowrap`}>{formatTime(c.date)}</td>
                      <td className={td}>
                        {c.subject_withheld || c.subject === null ? (
                          <em className="text-slate-600 dark:text-slate-400">message withheld: it contains a finding</em>
                        ) : (
                          c.subject
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h2 className="mb-3 mt-8 text-lg font-semibold">Findings ({hold.findings.length})</h2>
          {hold.findings.length === 0 ? (
            <p className="text-slate-600 dark:text-slate-400">No findings.</p>
          ) : (
            <div className={tableWrap}>
              <table className="w-full text-sm">
                <thead className="border-b border-slate-200 dark:border-slate-700">
                  <tr>
                    <th scope="col" className={th}>Severity</th>
                    <th scope="col" className={th}>Rule</th>
                    <th scope="col" className={th}>Verification</th>
                    <th scope="col" className={th}>Location</th>
                    <th scope="col" className={th}>Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {hold.findings.map((f, i) => (
                    <tr key={i}>
                      <td className={td}><SeverityBadge severity={f.severity} /></td>
                      <td className={`${td} font-mono text-xs`}>
                        {f.rule_id}
                        <div className="text-slate-600 dark:text-slate-400">{f.scanner}</div>
                      </td>
                      <td className={td}>
                        <VerificationBadge verification={f.verification} reason={f.verification_reason} />
                      </td>
                      <td className={`${td} break-all font-mono text-xs`}>{f.location}</td>
                      <td className={`${td} whitespace-pre-wrap break-words font-mono text-xs`}>{f.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <DecisionPanel hold={hold} onDone={reload} />
        </>
      )}
    </>
  )
}
