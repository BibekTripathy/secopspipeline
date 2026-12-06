// Shapes of the JSON API (see the gateway's API contract v1).

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'

export interface Session {
  user: string
  scopes: string[]
  csrf_token: string
  expires_at: string
}

export interface HoldSummary {
  id: string
  repo: string
  ref: string
  pusher: string
  created_at: string
  age: string
  worst_severity: Severity | null
  finding_count: number
  expires_at: string | null
  /** Absent on a normal row; a withheld row has withheld: true (WithheldHold). */
  withheld?: false
}

/**
 * A list row the server replaced because its text matched a credential rule.
 * It carries only server-generated fields (no repo, ref or pusher).
 */
export interface WithheldHold {
  id: string
  created_at: string
  withheld: true
  withheld_rules: string[]
}

export type HoldListItem = HoldSummary | WithheldHold

export interface Commit {
  sha: string
  short: string
  author: string
  date: string
  subject: string | null
  subject_withheld: boolean
}

export interface Finding {
  severity: Severity
  rule_id: string
  scanner: string
  location: string
  summary: string
  /** The provider's verdict on a credential; absent for findings without one. */
  verification?: 'verified' | 'unverified' | 'unknown'
  /** Fixed reason code behind the verdict (e.g. provider, error, disabled). */
  verification_reason?: string
}

export type HoldState = 'pending' | 'approved' | 'rejected' | 'expired'

export interface HoldDetail {
  id: string
  repo: string
  ref: string
  old_rev: string
  new_rev: string
  pusher: string
  created_at: string
  age: string
  expires_at: string | null
  state: HoldState
  resolved_by: string | null
  resolution_note: string | null
  commits: Commit[]
  findings: Finding[]
  reasons: string[]
}

export interface DecisionResult {
  status: string
  message: string
}

export interface AuditEntry {
  time: string
  push_id: string
  repo: string
  ref: string
  actor: string
  verdict: string
  finding_count: number
  reasons: string[]
  attempt: number
  hash: string
  /** Absent on a normal entry; a withheld entry has withheld: true (WithheldAuditEntry). */
  withheld?: false
}

/** An audit entry the server replaced because its text matched a credential rule. */
export interface WithheldAuditEntry {
  time: string
  push_id: string
  verdict: string
  finding_count: number
  attempt: number
  hash: string
  withheld: true
  withheld_rules: string[]
}

export type AuditListItem = AuditEntry | WithheldAuditEntry

export interface AuditPage {
  verification: { ok: boolean; entries: number; error: string | null }
  total: number
  page: number
  per_page: number
  entries: AuditListItem[]
}

export interface VerdictCounts {
  released: number
  blocked: number
  held: number
  approved: number
  rejected: number
  expired: number
}

export interface Overview {
  /** Time of the first audit entry; null when the log is empty. */
  since: string | null
  windows: { '24h': VerdictCounts; '7d': VerdictCounts; all: VerdictCounts }
  /** False when the audit log failed verification; counts cover only the verified entries. */
  audit_intact: boolean
  held_pending: number
  forward_pending: number
  /** All-time figures, kept for older clients; the page reads `windows`. */
  released: number
  blocked: number
  held: number
}
