// Response shapes of the Honeybee admin API (backend/src/honeybee/api). Field names follow the
// API exactly. Every string that originates from an agent, a tool, a document or an end user is
// typed `string` like any other: the rendering layer treats them as untrusted text.

import type { EvidenceReport, Source } from "./integrations";

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export const SEVERITIES: readonly Severity[] = ["info", "low", "medium", "high", "critical"];

export type Decision = "allow" | "deny" | "require_approval";
export const DECISIONS: readonly Decision[] = ["allow", "deny", "require_approval"];

export interface MfaState {
  enabled: boolean;
  /** This session passed the second factor (and the user still has one). */
  verified: boolean;
  /** The tenant requires a second factor. */
  required: boolean;
  /** Only the account page works until a second factor is set up. */
  setup_required: boolean;
}

export interface Me {
  user_id: string;
  tenant_id: string;
  email: string;
  display_name: string;
  roles: string[];
  permissions: string[];
  /** Someone else chose the password: the API answers 403 to all but the auth routes until it is changed. */
  password_change_required: boolean;
  mfa: MfaState;
  /** The organization has no agents and no operations, only shadow evaluations. */
  evaluation_only: boolean;
  signed_in_with: "password" | "sso";
  /** Somebody who comes through the identity provider need not have one. */
  has_password: boolean;
  /** The tenant has an identity provider, and this user is known there. */
  sso: { available: boolean; connected: boolean };
}

export interface Session {
  csrf_token: string;
  user: Me;
}

/** The password was right; a code from the authenticator app is still needed. */
export interface CodeChallenge {
  code_required: true;
  factor: "totp";
  challenge: string;
  expires_in: number;
}

export type LoginResponse = Session | CodeChallenge;

export interface MfaEnrolment {
  factor: "totp";
  secret: string;
  otpauth_uri: string;
  /** data:image/svg+xml URI */
  qr_svg: string;
}

export interface Tenant {
  id: string;
  slug: string;
  name: string;
  status: string;
  plan: string;
  kill_switch: boolean;
  kill_switch_reason: string | null;
  kill_switch_changed_at: string | null;
  delegation_configured: boolean;
  mfa_required: boolean;
  static_keys_allowed: boolean;
  /** False: not for any organization of this installation, whatever the one above says. */
  static_keys_allowed_by_operator: boolean;
}

export const RETENTION_KINDS = ["decisions", "events", "incidents", "llm_requests", "usage", "audit", "sign_ins", "shadow"] as const;
export type RetentionKind = (typeof RETENTION_KINDS)[number];
export type RetentionWindows = Record<`${RetentionKind}_days`, number>;

export interface Retention {
  windows: RetentionWindows;
  defaults: RetentionWindows;
  bounds: Record<`${RetentionKind}_days`, { min: number; max: number }>;
  customized: boolean;
  updated_by: string | null;
  updated_at: string | null;
  last_pruned: { at: string | null; audit_seq: number; deleted: Record<string, number> } | null;
}

export interface Overview {
  window_hours: number;
  bucket: "hour" | "day";
  generated_at: string;
  kill_switch: boolean;
  tool_calls: { total: number; allow: number; deny: number; require_approval: number };
  events_by_severity: Record<Severity, number>;
  top_categories: { category: string; count: number }[];
  series: {
    tool_calls: { t: string; decision: Decision; count: number }[];
    events: { t: string; severity: Severity; count: number }[];
  };
  top_denied_agents: { agent_id: string; agent_slug: string | null; denied: number }[];
  gateway_latency_ms: { p50: number | null; p95: number | null };
  agents: Record<string, number>;
  pending_approvals: number;
  open_incidents: number;
  unresolved_high_events: number;
}

export interface Agent {
  id: string;
  slug: string;
  name: string;
  description: string;
  environment: string;
  status: string;
  status_reason: string | null;
  status_changed_at: string | null;
  roles: string[];
  restricted_mode: boolean;
  requires_user_context: boolean;
  static_keys_allowed: boolean;
  rate_limit_per_minute: number | null;
  daily_token_budget: number | null;
  labels: Record<string, string>;
  created_at: string;
}

export interface AgentListItem extends Agent {
  calls_24h: number;
  denied_24h: number;
  approvals_24h: number;
  last_activity_at: string | null;
}

export interface AgentKey {
  key_id: string;
  name: string;
  scopes: string[];
  certificate: string | null; // the client certificate that has to come with it
  state: "active" | "revoked" | "expired";
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
}

export interface Grant {
  id: string;
  agent_id: string;
  tools: string[];
  resources: string[];
  reason: string;
  granted_by: string;
  state: "active" | "revoked" | "expired";
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

/** A workload that signs in as an agent with the tokens of its platform (ADR-0022). */
export interface AgentWorkload {
  workload_id: string;
  name: string;
  issuer_id: string;
  issuer_name: string;
  issuer: string;
  subject: string;
  scopes: string[];
  certificate: string | null;
  state: "active" | "revoked" | "issuer_off";
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

/** Whose signed tokens the company accepts from its agents. */
export interface IdentityIssuer {
  id: string;
  name: string;
  issuer: string;
  jwks_url: string | null;
  keys_given: boolean;
  max_lifetime_minutes: number;
  enabled: boolean;
  workloads: number;
  created_at: string;
  created_by: string;
}

export interface IdentityIssuers {
  audience: string; // what a token has to be meant for
  issuers: IdentityIssuer[];
}

export interface AgentDetail extends Agent {
  keys: AgentKey[];
  workloads: AgentWorkload[];
  grants: Grant[];
}

export interface AgentSession {
  id: string;
  external_id: string | null;
  labels: string[];
  max_classification: string;
  tool_call_count: number;
  denied_count: number;
  created_at: string;
  last_seen_at: string;
}

/** What an agent took in through any session and still counts in its others (ADR-0006). */
export interface CarriedOver {
  window_minutes: number;
  signed_sessions: boolean;
  labels: { name: string; until: string }[];
  classifications: { name: string; until: string }[];
}

export interface AgentSessions {
  sessions: AgentSession[];
  carried_over: CarriedOver;
}

export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "consumed" | "cancelled";

export interface Approval {
  id: string;
  status: ApprovalStatus;
  tool: string;
  requested_at: string | null;
  expires_at: string;
  decided_at: string | null;
  execute_before: string | null;
  decision_note: string | null;
  agent_id: string;
  agent_slug: string | null;
  tool_call_id: string | null;
  session_id: string | null;
  operation_hash: string;
  arguments_redacted: unknown;
  resource: string | null;
  user_subject: string | null;
  reasons: unknown[];
  risk: Record<string, unknown>;
  justification: { text: string | null; trust: "untrusted"; manipulation_signals: unknown[] };
  decided_by_email: string | null;
  consumed_at: string | null;
  /** What the customer's own records say about the operation, by the names the tool gives them; {} without records. */
  facts: Record<string, unknown>;
  facts_sha256: string | null;
  /** What the records say to each question of the workflow, and which system each came from; empty without one. */
  evidence: EvidenceReport[];
  sources: Record<string, Source>;
  /** How many different people have to approve, and what each has decided so far. */
  approvers_required: number;
  decisions: ApproverDecision[];
  /** Pending approvals only: the latest calls of the same operation that were let through, by any agent. */
  earlier_calls: EarlierCall[];
}

export interface ApproverDecision {
  user_email: string;
  decision: "approved" | "denied";
  note: string | null;
  decided_at: string;
}

export interface EarlierCall {
  id: string;
  seq: number;
  agent_id: string;
  status: string;
  created_at: string | null;
  reconciled_by: string | null;
}

export interface SecurityEvent {
  schema: string;
  id: number;
  uid: string;
  tenant_id: string;
  time: string | null;
  type: string;
  category: string;
  severity: Severity;
  confidence: number;
  title: string;
  description: string | null;
  agent_id: string | null;
  agent_slug?: string | null;
  session_id: string | null;
  tool_call_id: string | null;
  user_subject: string | null;
  detector: string | null;
  evidence: unknown;
  recommended_action: string | null;
  action_taken: string | null;
  status: "new" | "acknowledged" | "resolved" | "false_positive";
  incident_id: string | null;
  frameworks: {
    mitre_atlas: { version: string; techniques: string[] };
    owasp_llm_top10_2025: string[];
  };
}

export interface ToolCall {
  id: string;
  seq: number;
  agent_id: string;
  agent_slug: string | null;
  tool: string;
  decision: Decision;
  status: string;
  reason_codes: string[];
  risk_level: Severity;
  risk_score: number | null;
  findings_count: number;
  user_subject: string | null;
  resource: string | null;
  session_id: string | null;
  approval_id: string | null;
  error_code: string | null;
  /** The resource's HTTP status, when it answered (HTTP connectors only). */
  upstream_status: number | null;
  output_quarantined: boolean;
  gateway_latency_ms: number | null;
  upstream_latency_ms: number | null;
  created_at: string;
  completed_at: string | null;
}

export interface ToolCallDetail extends ToolCall {
  operation_hash: string;
  arguments_redacted: unknown;
  args_sha256: string;
  decision_detail: unknown;
  policy_version: number | null;
  output_sha256: string | null;
  output_findings_count: number;
  /** SHA-256 of the agent's idempotency key, on a call the policy let through; the key is not stored. */
  idempotency_key_sha256: string | null;
  /** The key the resource was sent with the call: what to look for in its records. */
  resource_idempotency_key: string | null;
  api_key_id: string | null;
  /** A call of unknown outcome: when the gateway asks the resource next, and how often it has. */
  next_lookup_at: string | null;
  lookup_attempts: number;
  reconciliation: { by: string | null; at: string | null; note: string | null } | null;
  events: SecurityEvent[];
}

export interface LlmRequest {
  id: string;
  seq: number;
  agent_id: string;
  agent_slug: string | null;
  session_id: string | null;
  provider: string;
  model: string;
  outcome: string;
  reason_codes: string[];
  risk_level: Severity;
  finish_reason: string | null;
  error_code: string | null;
  max_tokens: number;
  reserved_tokens: number;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  findings_count: number;
  redactions_count: number;
  latency_ms: number | null;
  created_at: string;
  completed_at: string | null;
}

export type IncidentStatus = "open" | "investigating" | "contained" | "resolved" | "closed";

export interface Incident {
  id: string;
  number: number;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  summary: string | null;
  agent_id: string | null;
  assignee_user_id: string | null;
  event_count: number;
  evidence: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
}

export interface ResponseAction {
  id: string;
  incident_id: string | null;
  action: string;
  target_agent_id: string | null;
  status: "proposed" | "executed" | "rejected" | "failed" | "skipped";
  reason: string;
  automatic: boolean;
  triggered_by_event_id: number | null;
  proposed_at: string;
  decided_by: string | null;
  decided_at: string | null;
  executed_at: string | null;
  result: Record<string, unknown>;
}

export interface IncidentDetail extends Incident {
  timeline: {
    at: string;
    actor_type: string;
    actor_id: string;
    kind: string;
    message: string;
    data: Record<string, unknown>;
  }[];
  events: SecurityEvent[];
  response_actions: ResponseAction[];
}

export interface PolicyVersion {
  version: number;
  status: "draft" | "active" | "archived";
  document_hash: string;
  comment: string;
  created_by: string;
  created_at: string;
  activated_by: string | null;
  activated_at: string | null;
  document?: Record<string, unknown>;
  /** What in it does not have the effect that it seems to have, in words. Said of one version, and of the active one. */
  outdated?: string[];
}

export interface AuditEntry {
  seq: number;
  occurred_at: string;
  actor_type: string;
  actor_id: string;
  action: string;
  target_type: string | null;
  target_id: string | null;
  outcome: string;
  details: Record<string, unknown> | null;
  key_version: number;
  prev_mac: string;
  mac: string;
}

export interface AuditVerification {
  ok: boolean;
  checked: number;
  head_seq: number | null;
  key_versions: number[];
  error: string | null;
  failed_seq: number | null;
  verified_at: string;
}

export interface UsageRow {
  tool_calls: number;
  allowed: number;
  denied: number;
  approvals_requested: number;
  llm_requests: number;
  llm_input_tokens: number;
  llm_output_tokens: number;
  llm_cost_micros: number;
  classifier_tokens: number;
}

export interface Usage {
  from: string;
  days: number;
  totals: UsageRow & { llm_cost_usd: number };
  per_day: (UsageRow & { day: string })[];
  per_agent: (UsageRow & { agent_id: string; agent_slug: string | null })[];
  per_model: {
    provider: string;
    model: string;
    requests: number;
    input_tokens: number;
    output_tokens: number;
    cost_usd: number;
  }[];
}

export interface DetectorMetrics {
  /** A detector's name, or for findings without one the event type of the deterministic control. */
  detector: string;
  kind: "detector" | "enforcement";
  events: number;
  by_severity: Record<Severity, number>;
  by_status: Record<SecurityEvent["status"], number>;
  labelled: number;
  precision: number | null;
  precision_ci95: [number, number] | null;
}

export interface DetectionMetrics {
  days: number;
  since: string;
  generated_at: string;
  totals: { events: number; labelled: number; false_positive: number; platform_actions_excluded: number };
  detectors: DetectorMetrics[];
  categories: { category: string; events: number }[];
  deny_reasons: { reason: string; count: number }[];
  llm_outcomes: { outcome: string; count: number }[];
}

export interface User {
  id: string;
  email: string;
  display_name: string;
  roles: string[];
  status: "active" | "disabled";
  external_subject: string | null;
  last_login_at: string | null;
  locked: boolean;
  password_change_required: boolean;
  /** When a temporary password stops working; null for one that does not expire. */
  password_expires_at: string | null;
  has_password: boolean;
  /** Connected with an identity of the organization's identity provider. */
  sso_connected: boolean;
  mfa_enabled: boolean;
  created_at: string;
}

export const ROLES = ["admin", "security_analyst", "approver", "policy_author", "agent_manager", "viewer"] as const;

/** Who signs people in for the organization (ADR-0023). */
export interface SsoProvider {
  name: string;
  issuer: string;
  client_id: string;
  enabled: boolean;
  /** Asked for besides openid, email and profile. */
  scopes: string[];
  /** A verified address in one of these connects an account at the first sign-in. */
  email_domains: string[];
  required_claims: Record<string, string>;
  /** The claim that brings the roles; null: roles are given here. */
  role_claim: string | null;
  roles: Record<string, string[]>;
  create_users: boolean;
  asks_second_factor: boolean;
  passwords_allowed: boolean;
  updated_at: string;
  updated_by: string;
}

export interface SsoSettings {
  /** To register at the provider; null: the operator has not said where the console is. */
  redirect_uri: string | null;
  provider: SsoProvider | null;
  users_connected: number;
  users_not_connected: number;
}
