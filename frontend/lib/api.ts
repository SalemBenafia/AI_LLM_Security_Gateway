import axios from "axios";
import { z } from "zod";

/**
 * Empty by default, meaning **same-origin**: requests go to `/api/...` and are
 * proxied to the backend by the Next.js rewrite in next.config.mjs.
 *
 * This is not a stylistic choice. Pointing the browser at the backend on a
 * different port makes every call cross-origin, which makes the browser send a
 * CORS preflight — and a preflight carries no cookies. Behind the instance's
 * token-auth edge that unauthenticated OPTIONS is rejected with 401, the
 * request never reaches the backend, and the user sees "Cannot reach the API
 * server". Staying same-origin removes the preflight entirely.
 *
 * Set NEXT_PUBLIC_API_URL to an absolute URL only when the API is genuinely on
 * another host and that host does not sit behind an auth edge.
 */
const BASE = process.env.NEXT_PUBLIC_API_URL ?? "";

/**
 * Session lives in an HttpOnly cookie, so `withCredentials` is what carries it.
 * There is no token in JS to attach — that is deliberate (see backend/core/security.py).
 */
export const api = axios.create({
  baseURL: `${BASE}/api`,
  withCredentials: true,
  headers: { "Content-Type": "application/json" },
});

/** One place that turns any transport failure into a readable message. */
export function apiError(error: unknown, fallback = "Request failed"): string {
  if (axios.isAxiosError(error)) {
    const detail = error.response?.data?.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail) && detail[0]?.msg) return String(detail[0].msg);
    if (error.code === "ERR_NETWORK") return "Cannot reach the API server.";
    return error.message || fallback;
  }
  return error instanceof Error ? error.message : fallback;
}

// --------------------------------------------------------------------------
// Schemas — shared between forms and responses so the contract is validated
// on the client rather than assumed.
// --------------------------------------------------------------------------
export const loginSchema = z.object({
  email: z.string().email("Enter a valid email address"),
  password: z.string().min(1, "Password is required"),
});

export const registerSchema = z.object({
  email: z.string().email("Enter a valid email address"),
  full_name: z.string().max(160).optional().default(""),
  password: z.string().min(8, "Use at least 8 characters"),
});

export type LoginInput = z.infer<typeof loginSchema>;
export type RegisterInput = z.infer<typeof registerSchema>;

export const userSchema = z.object({
  id: z.string(),
  email: z.string(),
  full_name: z.string(),
  role: z.string(),
  created_at: z.string().nullable().optional(),
});
export type User = z.infer<typeof userSchema>;

export type Decision = "ALLOW" | "MODIFY" | "BLOCK" | "HONEYPOT";

export interface SecurityEvent {
  id: string | null;
  request_id: string;
  conversation_id: string | null;
  user: string | null;
  user_role?: string;
  decision: Decision;
  attack: string;
  intent: string;
  severity: string;
  risk_score: number;
  effective_score: number;
  confidence: number;
  unknown_attack: boolean;
  fast_path: boolean;
  latency_ms: number;
  prompt_preview: string;
  owasp: string[];
  mitre_atlas: string[];
  is_false_positive?: boolean | null;
  created_at: string | null;
}

export interface DashboardStats {
  window_hours: number;
  total_requests: number;
  allowed: number;
  blocked: number;
  modified: number;
  honeypot: number;
  unknown_attacks: number;
  attack_rate: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  max_latency_ms: number;
  avg_risk_score: number;
  active_attackers: number;
  honeypot_sessions: number;
  pending_validation: number;
  attack_breakdown: Record<string, number>;
  models: Record<string, any>;
  event_pipeline: Record<string, any>;
  live_subscribers: number;
  application?: { users: number; conversations: number; messages: number };
}

// --------------------------------------------------------------------------
// Endpoints
// --------------------------------------------------------------------------
export const auth = {
  login: (data: LoginInput) => api.post("/auth/login", data).then((r) => userSchema.parse(r.data)),
  register: (data: RegisterInput) =>
    api.post("/auth/register", data).then((r) => userSchema.parse(r.data)),
  logout: () => api.post("/auth/logout").then((r) => r.data),
  me: () => api.get("/auth/me").then((r) => userSchema.parse(r.data)),
};

export const chat = {
  send: (message: string, conversation_id?: string | null) =>
    api.post("/chat", { message, conversation_id: conversation_id ?? null }).then((r) => r.data),
  conversations: () => api.get("/conversations").then((r) => r.data),
  messages: (id: string) => api.get(`/conversations/${id}`).then((r) => r.data),
  remove: (id: string) => api.delete(`/conversations/${id}`).then((r) => r.data),
};

export const admin = {
  dashboard: (hours = 24) =>
    api.get<DashboardStats>("/admin/dashboard", { params: { hours } }).then((r) => r.data),
  events: (params: Record<string, unknown> = {}) =>
    api.get("/admin/events", { params }).then((r) => r.data),
  event: (id: string) => api.get(`/admin/events/${id}`).then((r) => r.data),
  feedback: (id: string, body: Record<string, unknown>) =>
    api.post(`/admin/events/${id}/feedback`, body).then((r) => r.data),
  analytics: (hours = 168) =>
    api.get("/admin/analytics", { params: { hours } }).then((r) => r.data),
  taxonomy: () => api.get("/admin/taxonomy").then((r) => r.data),
  users: (params: Record<string, unknown> = {}) =>
    api.get("/admin/users", { params }).then((r) => r.data),
  user: (id: string, hours = 720) =>
    api.get(`/admin/users/${id}`, { params: { hours } }).then((r) => r.data),
  riskProfiles: () => api.get("/admin/risk-profiles").then((r) => r.data),
  conversations: () => api.get("/admin/conversations").then((r) => r.data),
  conversation: (id: string) => api.get(`/admin/conversations/${id}`).then((r) => r.data),
  honeypot: (onlyNovel = false, userRef?: string) =>
    api
      .get("/admin/honeypot/sessions", {
        params: { only_novel: onlyNovel, user_ref: userRef },
      })
      .then((r) => r.data),
  validationQueue: (status = "pending") =>
    api.get("/admin/validation/queue", { params: { status } }).then((r) => r.data),
  review: (id: string, body: Record<string, unknown>) =>
    api.post(`/admin/validation/${id}/review`, body).then((r) => r.data),
  exportApproved: () => api.get("/admin/validation/export").then((r) => r.data),
  knowledge: (attack?: string) =>
    api.get("/admin/knowledge", { params: { attack } }).then((r) => r.data),
  knowledgeGraph: () => api.get("/admin/knowledge/graph").then((r) => r.data),
  policy: () => api.get("/admin/policy").then((r) => r.data),
  updatePolicy: (body: Record<string, unknown>) =>
    api.put("/admin/policy", body).then((r) => r.data),
  models: () => api.get("/admin/models").then((r) => r.data),
  promote: (body: Record<string, unknown>) =>
    api.post("/admin/models/promote", body).then((r) => r.data),
  reload: (which?: string) => api.post("/admin/models/reload", { which }).then((r) => r.data),
  redteamSuites: () => api.get("/admin/redteam/suites").then((r) => r.data),
  runSuite: (name: string) => api.post(`/admin/redteam/suite/${name}`).then((r) => r.data),
  runPrompts: (prompts: string[]) =>
    api.post("/admin/redteam/run", { prompts }).then((r) => r.data),
};

/**
 * WebSocket URL for the live event stream (cookie auth travels with it).
 *
 * Resolved against the page's own origin when BASE is empty — `new URL` needs
 * an absolute base, and same-origin is the whole point of the default.
 */
export function eventsSocketUrl(): string {
  const origin = BASE || (typeof window !== "undefined" ? window.location.origin : "");
  const url = new URL(`${origin}/api/admin/ws/events`);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
}
