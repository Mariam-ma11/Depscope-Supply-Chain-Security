export type Status = 'pending' | 'running' | 'completed' | 'partial' | 'failed' | 'skipped'
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN'
export type Category = 'vulnerability' | 'malicious' | 'lookalike' | 'secret' | 'container' | 'misconfiguration'

export interface Project {
  id: string
  name: string
  source: 'github' | 'zip'
  repository_url: string
  default_branch: string
  image_reference: string
  sample: string
  created_at: string
}

export interface Scan {
  id: string
  project_id: string
  trigger: 'manual' | 'push' | 'pull_request'
  ref: string
  commit_sha: string
  pull_request_number: number | null
  status: Status
  error_message: string
  created_at: string
  started_at: string | null
  finished_at: string | null
}

export interface Task {
  id: string
  scanner: 'osv-scanner' | 'syft' | 'gitleaks' | 'trivy'
  scanner_version: string
  integrity_verified: boolean
  status: Status
  error_message: string
  note: string
  raw_count: number
  started_at: string | null
  finished_at: string | null
}

export interface Summary {
  level: Severity | 'NONE'
  totals_by_severity: Partial<Record<Severity, number>>
  totals_by_category: Partial<Record<Category, number>>
  ranking_mode: 'full' | 'partial' | 'severity_only'
  ranking_note: string
  ranking_data_date: string
  passed: boolean
}

export interface ProjectRow extends Project {
  checked_count: number
  last_scan: Scan | null
  summary: Summary | null
}

export interface ScanDetail {
  scan: Scan
  project: Project
  tasks: Task[]
  summary: Summary | null
  component_count: number
  checked_count: number
}

export type Urgency = 'today' | 'week' | 'month' | 'later'

export interface Overview {
  level: Urgency | 'clear'
  headline: string
  text: string
  risks: string[]
  counts: [number, number, number, number]
  unchecked: string
}

export interface Item {
  rank: number
  key: string
  title: string
  reason: string
  severity: Severity
  category: Category
  package_name: string
  installed_version: string
  fixed_version: string
  ecosystem: string
  known_exploited: boolean
  epss_score: number | null
  cvss_score: number | null
  file_path: string
  line_number: number | null
  evidence: string
  summary: string
  description: string
  path: string[]
  advisories: string[]
  finding_ids: string[]
  urgency: Urgency
  meaning: string
  why: string
  fix: { title: string; code: string; note: string }
  dev_only: boolean
  count: number
}

export interface Finding {
  id: string
  component_id: string | null
  category: Category
  severity: Severity
  title: string
  advisory_id: string
  aliases: string[]
  package_name: string
  installed_version: string
  fixed_version: string
  known_exploited: boolean
  epss_score: number | null
  cvss_score: number | null
  file_path: string
  line_number: number | null
  evidence_redacted: string
  reference_url: string
  group_key: string
  dev_only: boolean
  fix_first_rank: number
}

export interface Component {
  id: string
  name: string
  version: string
  ecosystem: string
  is_direct: boolean | null
  dependency_path: string[]
  findings: number
  flag: '' | 'malicious' | 'needs_review'
}

export interface ServerStatus {
  scanners: { name: Task['scanner']; version: string; verified: boolean }[]
  github: { webhook: boolean; reports_status: boolean; webhook_url: string }
  limits: { upload_mb: number; extracted_mb: number; files: number }
}

export interface Evaluation {
  state: 'running' | 'finished' | 'failed'
  started_at: string
  finished_at: string | null
  expected: number
  found: number
  missed: number
  false_alarms: number
  fixed: number
  seconds: number
  error: string
  projects: {
    name: string
    description: string
    scan_id: string
    status: Status
    message: string
    seconds: number
    checks: { id: string; kind: Category; package?: string; advisory?: string; file?: string; line?: number; about: string; absent?: boolean; found: boolean; note: string }[]
    false_alarms: string[]
    clean: boolean
    additional: number
  }[]
}
