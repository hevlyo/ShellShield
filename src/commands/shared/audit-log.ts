import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { Config } from "../../types";

export interface AuditLogEntry {
  id?: string;
  timestamp?: string;
  command?: string;
  blocked?: boolean;
  decision?: "blocked" | "allowed" | "warn" | "approved";
  mode?: Config["mode"];
  source?: "check" | "paste" | "stdin" | "run";
  rule?: string;
  reason?: string;
  suggestion?: string;
}

export function auditLogPath(): string {
  const override = (process.env.SHELLSHIELD_AUDIT_PATH || "").trim();
  if (override.length > 0) return override;

  const dirOverride = (process.env.SHELLSHIELD_AUDIT_DIR || "").trim();
  const baseDir = dirOverride.length > 0 ? dirOverride : join(homedir(), ".shellshield");
  return join(baseDir, "audit.log");
}

function parseAuditEntry(line: string): AuditLogEntry | null {
  try {
    const parsed = JSON.parse(line);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as AuditLogEntry;
    }
  } catch {
    return null;
  }
  return null;
}

function hasTriggeredRule(entry: AuditLogEntry): boolean {
  if (entry.blocked === true) return true;
  if (typeof entry.reason === "string" && entry.reason.trim().length > 0) return true;
  if (typeof entry.rule === "string" && entry.rule.trim().length > 0) return true;
  if (
    entry.decision === "blocked" ||
    entry.decision === "warn" ||
    entry.decision === "approved"
  ) {
    return true;
  }
  return false;
}

export function readLastTriggeredAuditEntry(path: string): AuditLogEntry | null {
  if (!existsSync(path)) return null;
  try {
    const content = readFileSync(path, "utf8");
    const lines = content.split(/\r?\n/).filter(Boolean);
    for (let i = lines.length - 1; i >= 0; i--) {
      const entry = parseAuditEntry(lines[i]);
      if (!entry) continue;
      if (hasTriggeredRule(entry)) return entry;
    }
  } catch {
    return null;
  }
  return null;
}

export function readAuditEntries(path: string): AuditLogEntry[] {
  if (!existsSync(path)) return [];
  try {
    const content = readFileSync(path, "utf8");
    const lines = content.split(/\r?\n/).filter(Boolean);
    const entries: AuditLogEntry[] = [];
    for (const line of lines) {
      const parsed = parseAuditEntry(line);
      if (parsed) entries.push(parsed);
    }
    return entries;
  } catch {
    return [];
  }
}

export function extractRunUrl(command: string | undefined): string | undefined {
  if (!command) return undefined;
  const prefix = "shellshield run ";
  if (!command.startsWith(prefix)) return undefined;
  const value = command.slice(prefix.length).trim();
  return value.length > 0 ? value : undefined;
}

export function isRunReceiptEntry(entry: AuditLogEntry): boolean {
  if (entry.source === "run") return true;
  return typeof extractRunUrl(entry.command) === "string";
}
