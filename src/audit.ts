import { appendFileSync, existsSync, mkdirSync, renameSync, statSync } from "node:fs";
import { join } from "node:path";
import { homedir, hostname } from "node:os";
import { createHash } from "node:crypto";
import { BlockResult, Config } from "./types";

export interface AuditMeta {
  mode?: Config["mode"];
  threshold?: number;
  source?: "check" | "stdin" | "paste" | "run";
  decision?: "blocked" | "allowed" | "warn" | "approved";
}

export type AuditMode = "all" | "blocked" | "off";

function getAuditDir(): string {
  const dir = (process.env.SHELLSHIELD_AUDIT_DIR || "").trim();
  return dir.length > 0 ? dir : join(homedir(), ".shellshield");
}

function getAuditPath(): string {
  const p = (process.env.SHELLSHIELD_AUDIT_PATH || "").trim();
  return p.length > 0 ? p : join(getAuditDir(), "audit.log");
}

function getAuditMode(): AuditMode {
  if ((process.env.SHELLSHIELD_AUDIT_DISABLED || "").trim() === "1") return "off";

  const raw = (process.env.SHELLSHIELD_AUDIT_MODE || "").trim().toLowerCase();
  if (raw === "blocked" || raw === "off" || raw === "all") return raw;

  return "all";
}

function shouldWriteDecision(decision: AuditMeta["decision"], auditMode: AuditMode): boolean {
  if (auditMode === "off") return false;
  if (auditMode === "all") return true;
  return decision === "blocked" || decision === "warn" || decision === "approved";
}

function rotateIfNeededAfterWrite(logPath: string, line: string, auditMode: AuditMode): void {
  if (auditMode !== "all" || !existsSync(logPath)) return;
  try {
    const stats = statSync(logPath);
    if (stats.size <= 1 * 1024 * 1024) return;
    const backupPath = logPath + ".1";
    renameSync(logPath, backupPath);
    appendFileSync(logPath, line);
  } catch {
    return;
  }
}

function inferDecision(result: BlockResult, meta: AuditMeta): AuditMeta["decision"] {
  if (meta.decision) return meta.decision;
  if (result.blocked) return "blocked";

  const maybeReason = (result as Partial<{ reason: string }>).reason;
  if (typeof maybeReason === "string" && maybeReason.length > 0) return "warn";
  return "allowed";
}

interface BuildEntryOptions {
  includeId: boolean;
  includeContext: boolean;
}

function buildAuditEntry(
  command: string,
  result: BlockResult,
  meta: AuditMeta,
  options: BuildEntryOptions
) {
  const rule = (result as Partial<{ rule: string }>).rule;
  const reason = (result as Partial<{ reason: string }>).reason;
  const suggestion = (result as Partial<{ suggestion: string }>).suggestion;

  return {
    v: 1,
    id: options.includeId
      ? createHash("sha256").update(command).digest("hex").slice(0, 12)
      : undefined,
    timestamp: new Date().toISOString(),
    user: options.includeContext ? process.env.USER || "unknown" : undefined,
    host: options.includeContext ? hostname() : undefined,
    cwd: options.includeContext ? process.cwd() : undefined,
    shell: options.includeContext ? process.env.SHELL || undefined : undefined,

    command,
    blocked: result.blocked,
    decision: inferDecision(result, meta),
    severity: result.blocked ? "high" : "info",

    rule: typeof rule === "string" && rule.length > 0 ? rule : undefined,
    reason: typeof reason === "string" && reason.length > 0 ? reason : undefined,
    suggestion: typeof suggestion === "string" && suggestion.length > 0 ? suggestion : undefined,

    mode: meta.mode || process.env.SHELLSHIELD_MODE || undefined,
    threshold: typeof meta.threshold === "number" ? meta.threshold : undefined,
    source: meta.source || undefined,

    contextPath: options.includeContext ? process.env.SHELLSHIELD_CONTEXT_PATH || undefined : undefined,
    maxSubshellDepth: options.includeContext
      ? process.env.SHELLSHIELD_MAX_SUBSHELL_DEPTH || undefined
      : undefined,
  };
}

function writeAuditEntry(entry: Record<string, unknown>): void {
  try {
    const auditMode = getAuditMode();
    const decision = entry.decision as AuditMeta["decision"];
    if (!shouldWriteDecision(decision, auditMode)) return;

    const auditDir = getAuditDir();
    if (!existsSync(auditDir)) mkdirSync(auditDir, { recursive: true });

    const logPath = getAuditPath();
    const line = JSON.stringify(entry) + "\n";
    appendFileSync(logPath, line);
    rotateIfNeededAfterWrite(logPath, line, auditMode);
  } catch {
    return;
  }
}

export function logAuditAllowed(command: string, meta: AuditMeta = {}): void {
  const result: BlockResult = { blocked: false };
  writeAuditEntry(
    buildAuditEntry(command, result, { ...meta, decision: "allowed" }, {
      includeId: false,
      includeContext: false,
    })
  );
}

export function logAuditDecision(command: string, result: BlockResult, meta: AuditMeta = {}): void {
  writeAuditEntry(
    buildAuditEntry(command, result, meta, {
      includeId: true,
      includeContext: true,
    })
  );
}

export function logAudit(command: string, result: BlockResult, meta: AuditMeta = {}): void {
  const decision = inferDecision(result, meta);
  if (!result.blocked && decision === "allowed") {
    logAuditAllowed(command, meta);
    return;
  }

  logAuditDecision(command, result, meta);
}
