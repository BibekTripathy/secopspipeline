import { useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { Navigate, useNavigate } from 'react-router'
import { ApiError } from '../api'
import { useAuth } from '../auth'
import { ErrorBox } from '../components/ui'
import { useTitle } from '../hooks'

export default function Login() {
  useTitle('Sign in')
  const { session, loading, login } = useAuth()
  const navigate = useNavigate()
  // Uncontrolled input: the token is read once at submit, cleared at once,
  // and never placed in React state, storage or any global.
  const input = useRef<HTMLInputElement>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (!loading && session) return <Navigate to="/" replace />

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    const el = input.current
    if (!el) return
    const token = el.value.trim()
    el.value = ''
    if (!token) {
      setError('Enter your access token.')
      el.focus()
      return
    }
    setBusy(true)
    setError(null)
    try {
      await login(token)
      navigate('/', { replace: true })
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) setError('This token lacks the review scope.')
      else if (err instanceof ApiError && err.status === 401) setError('Invalid, expired or revoked token.')
      else if (err instanceof ApiError && err.status === 429) {
        const n = err.retryAfter
        setError(
          n === undefined
            ? 'Too many sign-in attempts. Try again later.'
            : `Too many sign-in attempts. Try again in ${n} ${n === 1 ? 'second' : 'seconds'}.`,
        )
      } else setError(err instanceof ApiError ? err.message : 'Sign-in failed.')
      setBusy(false)
      el.focus()
    }
  }

  return (
    <main className="mx-auto mt-16 max-w-md px-4">
      <h1 className="mb-1 text-2xl font-semibold">Gateway reviewer</h1>
      <p className="mb-6 text-slate-600 dark:text-slate-400">
        Sign in with a personal access token that has the review scope.
      </p>
      <form onSubmit={onSubmit} className="space-y-4 rounded-lg border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-700 dark:bg-slate-900">
        {error && <ErrorBox error={error} />}
        <div>
          <label htmlFor="pat" className="mb-1 block text-sm font-medium">
            Access token
          </label>
          <input
            ref={input}
            id="pat"
            name="token"
            type="password"
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            required
            className="w-full rounded border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-600 dark:bg-slate-950"
          />
        </div>
        <button
          type="submit"
          disabled={busy}
          className="w-full rounded bg-indigo-700 px-4 py-2 font-medium text-white hover:bg-indigo-800 disabled:opacity-50"
        >
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </main>
  )
}
