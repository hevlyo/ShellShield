import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { logAudit } from "../src/audit";

describe("audit telemetry", () => {
  test("writes structured entry with decision + rule", () => {
    const prevPath = process.env.SHELLSHIELD_AUDIT_PATH;
    const prevDir = process.env.SHELLSHIELD_AUDIT_DIR;

    const dir = mkdtempSync(join(tmpdir(), "shellshield-audit-"));
    const logPath = join(dir, "audit.log");

    try {
      process.env.SHELLSHIELD_AUDIT_PATH = logPath;
      process.env.SHELLSHIELD_AUDIT_DIR = dir;

      logAudit(
        "rm -rf /",
        {
          blocked: true,
          reason: "CRITICAL PATH PROTECTED",
          suggestion: "Do not delete /",
          rule: "CoreAstRule",
        },
        { decision: "blocked", mode: "enforce", threshold: 50, source: "stdin" }
      );

      const raw = readFileSync(logPath, "utf8").trim();
      const entry = JSON.parse(raw);

      expect(entry.v).toBe(1);
      expect(entry.blocked).toBe(true);
      expect(entry.decision).toBe("blocked");
      expect(entry.rule).toBe("CoreAstRule");
      expect(entry.reason).toBe("CRITICAL PATH PROTECTED");
      expect(entry.source).toBe("stdin");
    } finally {
      if (prevPath === undefined) delete process.env.SHELLSHIELD_AUDIT_PATH;
      else process.env.SHELLSHIELD_AUDIT_PATH = prevPath;

      if (prevDir === undefined) delete process.env.SHELLSHIELD_AUDIT_DIR;
      else process.env.SHELLSHIELD_AUDIT_DIR = prevDir;

      try {
        rmSync(dir, { recursive: true, force: true });
      } catch {
        // best-effort
      }
    }
  });

  test("audit mode blocked skips allowed entries but keeps blocked ones", () => {
    const prevMode = process.env.SHELLSHIELD_AUDIT_MODE;
    const prevPath = process.env.SHELLSHIELD_AUDIT_PATH;
    const prevDir = process.env.SHELLSHIELD_AUDIT_DIR;

    const dir = mkdtempSync(join(tmpdir(), "shellshield-audit-mode-"));
    const logPath = join(dir, "audit.log");

    try {
      process.env.SHELLSHIELD_AUDIT_MODE = "blocked";
      process.env.SHELLSHIELD_AUDIT_PATH = logPath;
      process.env.SHELLSHIELD_AUDIT_DIR = dir;

      logAudit("ls -la", { blocked: false }, { decision: "allowed" });
      expect(existsSync(logPath)).toBe(false);

      logAudit(
        "rm -rf /",
        { blocked: true, reason: "TEST", suggestion: "noop", rule: "CoreAstRule" },
        { decision: "blocked", source: "check" }
      );
      expect(existsSync(logPath)).toBe(true);
      const content = readFileSync(logPath, "utf8");
      expect(content).toContain("\"decision\":\"blocked\"");
    } finally {
      if (prevMode === undefined) delete process.env.SHELLSHIELD_AUDIT_MODE;
      else process.env.SHELLSHIELD_AUDIT_MODE = prevMode;

      if (prevPath === undefined) delete process.env.SHELLSHIELD_AUDIT_PATH;
      else process.env.SHELLSHIELD_AUDIT_PATH = prevPath;

      if (prevDir === undefined) delete process.env.SHELLSHIELD_AUDIT_DIR;
      else process.env.SHELLSHIELD_AUDIT_DIR = prevDir;

      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("audit mode off disables logging and honors legacy disable flag", () => {
    const prevMode = process.env.SHELLSHIELD_AUDIT_MODE;
    const prevDisabled = process.env.SHELLSHIELD_AUDIT_DISABLED;
    const prevPath = process.env.SHELLSHIELD_AUDIT_PATH;
    const prevDir = process.env.SHELLSHIELD_AUDIT_DIR;

    const dir = mkdtempSync(join(tmpdir(), "shellshield-audit-off-"));
    const logPath = join(dir, "audit.log");

    try {
      process.env.SHELLSHIELD_AUDIT_MODE = "off";
      process.env.SHELLSHIELD_AUDIT_PATH = logPath;
      process.env.SHELLSHIELD_AUDIT_DIR = dir;
      logAudit("rm -rf /", { blocked: true, reason: "TEST", suggestion: "noop" }, {});
      expect(existsSync(logPath)).toBe(false);

      process.env.SHELLSHIELD_AUDIT_MODE = "all";
      process.env.SHELLSHIELD_AUDIT_DISABLED = "1";
      logAudit("rm -rf /", { blocked: true, reason: "TEST", suggestion: "noop" }, {});
      expect(existsSync(logPath)).toBe(false);
    } finally {
      if (prevMode === undefined) delete process.env.SHELLSHIELD_AUDIT_MODE;
      else process.env.SHELLSHIELD_AUDIT_MODE = prevMode;

      if (prevDisabled === undefined) delete process.env.SHELLSHIELD_AUDIT_DISABLED;
      else process.env.SHELLSHIELD_AUDIT_DISABLED = prevDisabled;

      if (prevPath === undefined) delete process.env.SHELLSHIELD_AUDIT_PATH;
      else process.env.SHELLSHIELD_AUDIT_PATH = prevPath;

      if (prevDir === undefined) delete process.env.SHELLSHIELD_AUDIT_DIR;
      else process.env.SHELLSHIELD_AUDIT_DIR = prevDir;

      rmSync(dir, { recursive: true, force: true });
    }
  });
});
