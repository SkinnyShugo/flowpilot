// Mirrors backend/internal/model. Keep in sync.
export type NodeType = 'trigger' | 'validate' | 'identify' | 'action' | 'ai_process' | 'ai_task' | 'if_else' | 'approval' | 'notify'

export interface FlowNode {
  id: string
  type: NodeType
  name: string
  uses?: string
  config?: Record<string, unknown>
  position: { x: number; y: number }
}
export interface FlowEdge { from: string; to: string; branch?: 'true' | 'false'; sourcePort?: string; targetPort?: string }
export interface Definition { nodes: FlowNode[]; edges: FlowEdge[] }

export interface Workflow {
  id: string
  name: string
  description: string
  template?: string
  definition: Definition
  signature?: string
  signingKeyId?: string
  enabled: boolean
  createdAt: string
  updatedAt: string
}

export type RunStatus = 'pending' | 'running' | 'waiting_approval' | 'succeeded' | 'failed' | 'rejected' | 'skipped' | 'cancelled'

export interface StepState {
  nodeId: string
  status: RunStatus
  output?: Record<string, unknown>
  error?: string
  attempts: number
  startedAt?: string
  finishedAt?: string
}
export interface Run {
  id: string
  workflowId: string
  status: RunStatus
  input: Record<string, unknown>
  steps: Record<string, StepState>
  error?: string
  createdAt: string
  updatedAt: string
}
export interface LogEntry { id: number; runId: string; nodeId?: string; level: string; message: string; fields?: Record<string, unknown>; time: string }
export interface Approval {
  id: string; runId: string; nodeId: string; title: string; summary: string
  context?: Record<string, unknown>; status: 'pending' | 'approved' | 'rejected'
  decidedBy?: string; comment?: string; createdAt: string; decidedAt?: string
}
export type ProviderKind = 'openai_compatible' | 'anthropic' | 'gemini' | 'ollama' | 'local'
export interface Provider { id: string; name: string; kind: ProviderKind; baseUrl?: string; defaultModel: string; keyHint?: string; options?: { langchain?: boolean } & Record<string, unknown>; createdAt: string }
/** LangChain capability reported by a worker in the provider test result. */
export interface LangChainStatus { enabled: boolean; installed: boolean; ready: boolean; reason: string; provider_enabled?: boolean; test?: { ok: boolean; reply?: string; error?: string } }
export interface Stats { workflows: number; runs: number; runsByStatus: Record<string, number>; pendingApprovals: number; providers: number }
export interface Issue {
  id: string; shortId: string; title: string; culprit: string; permalink: string; level: string
  status: string; count: string; userCount: number; firstSeen: string; lastSeen: string; substatus?: string; impact: number
}
export interface Template { id: string; name: string; description: string; definition: Definition }
export interface AuditEntry { id: number; time: string; actorKind: 'human' | 'system'; actorId: string; action: string; resource: string; runId?: string; details?: Record<string, unknown> }

export interface User {
  id: string
  email: string
  name: string
  roles: string[]
  disabled: boolean
  lockedUntil?: string
  mfaEnabled?: boolean
  /** Has at least one SSO (OIDC) identity. */
  federated?: boolean
  createdAt: string
  lastLoginAt?: string
}
