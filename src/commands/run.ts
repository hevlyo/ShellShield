import { createHash } from "node:crypto";
import { mkdirSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { getConfiguration } from "../config";
import { checkDestructive } from "../parser/analyzer";
import { logAuditDecision } from "../audit";
import { scoreUrlRisk } from "../security/validators";
import { Config } from "../types";
import { CommandHandler } from "./types";

interface ScriptFinding {
  line: number;
  command: string;
  reason: string;
  suggestion: string;
  rule?: string;
}

function shouldAnalyzeScriptLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#")) return false;
  if (/^(if|then|fi|for|while|until|do|done|case|esac|function)\b/i.test(trimmed)) return false;
  if (trimmed === "{" || trimmed === "}") return false;

  return /\b(rm|shred|dd|mkfs|find|xargs|curl|wget|bash|sh|zsh|python|node|ruby|perl|php|systemctl)\b|[|`]|(\$\()|(&&)|(\|\|)|(;)/i.test(
    trimmed
  );
}

function analyzeRemoteScript(script: string, config: Config): ScriptFinding[] {
  const findings: ScriptFinding[] = [];
  const lines = script.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!shouldAnalyzeScriptLine(line)) continue;

    const result = checkDestructive(line, 0, config);
    if (!result.blocked) continue;

    findings.push({
      line: i + 1,
      command: line,
      reason: result.reason,
      suggestion: result.suggestion,
      rule: result.rule,
    });

    if (findings.length >= 20) break;
  }

  return findings;
}

function printScriptPreview(script: string, limit = 30): void {
  const lines = script.split(/\r?\n/);
  const capped = lines.slice(0, limit);
  const width = String(Math.max(capped.length, 1)).length;
  for (let i = 0; i < capped.length; i++) {
    const n = String(i + 1).padStart(width, " ");
    const value = capped[i].length > 200 ? `${capped[i].slice(0, 200)}...` : capped[i];
    console.log(`${n} | ${value}`);
  }
  if (lines.length > capped.length) {
    console.log(`... (${lines.length - capped.length} more lines)`);
  }
}

async function promptYesNo(message: string): Promise<boolean> {
  if (!process.stdin.isTTY || !process.stderr.isTTY) return false;
  const { createInterface } = await import("node:readline");
  const rl = createInterface({
    input: process.stdin,
    output: process.stderr,
  });

  try {
    const answer = await new Promise<string>((resolve) => {
      rl.question(message, resolve);
    });
    const lower = answer.trim().toLowerCase();
    return lower === "y" || lower === "yes";
  } finally {
    rl.close();
  }
}

export const handler: CommandHandler = {
  async run(args: string[]): Promise<void> {
    const idx = args.indexOf("--run");
    const url = args[idx + 1];
    if (!url || url.startsWith("--")) {
      console.error("Usage: shellshield --run <url> [--yes] [--force] [--dry-run]");
      process.exit(1);
    }

    const config = getConfiguration();
    const autoApprove = args.includes("--yes");
    const force = args.includes("--force");
    const dryRun = args.includes("--dry-run");
    const runCommand = `shellshield run ${url}`;
    const risk = scoreUrlRisk(url, config.trustedDomains);

    if (risk.reasons.includes("INVALID_URL")) {
      console.error(`Invalid URL: ${url}`);
      process.exit(1);
    }

    let script = "";
    let contentType = "";
    try {
      const response = await fetch(url);
      if (!response.ok) {
        console.error(`Failed to download script: HTTP ${response.status}`);
        process.exit(1);
      }
      contentType = response.headers.get("content-type") || "";
      script = await response.text();
    } catch (error) {
      console.error(`Failed to download script: ${String(error)}`);
      process.exit(1);
    }

    if (!script.trim()) {
      const reason = "REMOTE SCRIPT EMPTY";
      logAuditDecision(
        runCommand,
        {
          blocked: true,
          reason,
          suggestion: "The downloaded script is empty. Review the URL before retrying.",
          rule: "RemoteRun",
        },
        { source: "run", mode: config.mode, threshold: config.threshold, decision: "blocked" }
      );
      console.error(reason);
      process.exit(2);
    }

    const bytes = new TextEncoder().encode(script).length;
    if (bytes > 1024 * 1024) {
      const reason = "REMOTE SCRIPT TOO LARGE";
      logAuditDecision(
        runCommand,
        {
          blocked: true,
          reason,
          suggestion: "Script is larger than 1MB. Download manually and inspect before executing.",
          rule: "RemoteRun",
        },
        { source: "run", mode: config.mode, threshold: config.threshold, decision: "blocked" }
      );
      console.error(reason);
      process.exit(2);
    }

    const scriptHash = createHash("sha256").update(script).digest("hex");
    const lineCount = script.split(/\r?\n/).length;
    const findings = analyzeRemoteScript(script, config);

    console.log("ShellShield Remote Run");
    console.log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    console.log(`URL: ${url}`);
    console.log(`Content-Type: ${contentType || "(unknown)"}`);
    console.log(`Bytes: ${bytes}`);
    console.log(`Lines: ${lineCount}`);
    console.log(`SHA256: ${scriptHash}`);
    console.log(`Risk Score: ${risk.score}/100`);
    if (risk.reasons.length > 0) {
      console.log(`Risk Reasons: ${risk.reasons.join(", ")}`);
    }
    console.log(`Trusted Domain: ${risk.trusted ? "yes" : "no"}`);
    console.log(`Findings: ${findings.length}`);
    if (findings.length > 0) {
      for (const finding of findings.slice(0, 5)) {
        console.log(`- L${finding.line}: ${finding.reason} (${finding.command})`);
      }
      if (findings.length > 5) {
        console.log(`- ... and ${findings.length - 5} more findings`);
      }
    }
    console.log("");
    console.log("Preview:");
    printScriptPreview(script, 30);
    console.log("");

    const highRisk = risk.score >= 70;
    if (!force && config.mode === "enforce" && (highRisk || findings.length > 0)) {
      const reason = highRisk ? "REMOTE URL RISK TOO HIGH" : "REMOTE SCRIPT FINDINGS DETECTED";
      const suggestion = highRisk
        ? "Use a trusted HTTPS source, or run again with --force after manual review."
        : "Script contains commands blocked in enforce mode. Review before executing.";
      logAuditDecision(
        runCommand,
        { blocked: true, reason, suggestion, rule: "RemoteRun" },
        { source: "run", mode: config.mode, threshold: config.threshold, decision: "blocked" }
      );
      console.error(reason);
      console.error(`Suggestion: ${suggestion}`);
      process.exit(2);
    }

    if (dryRun) {
      const details = `dry-run; sha256=${scriptHash}; risk=${risk.score}; findings=${findings.length}`;
      logAuditDecision(
        runCommand,
        { blocked: false, reason: "REMOTE SCRIPT REVIEWED", suggestion: details, rule: "RemoteRun" },
        { source: "run", mode: config.mode, threshold: config.threshold, decision: "allowed" }
      );
      console.log("Dry run complete. Script was not executed.");
      process.exit(0);
    }

    if (!autoApprove && (!process.stdin.isTTY || !process.stderr.isTTY)) {
      logAuditDecision(
        runCommand,
        {
          blocked: true,
          reason: "REMOTE SCRIPT CONFIRMATION REQUIRED",
          suggestion: "Re-run with --yes to execute non-interactively.",
          rule: "RemoteRun",
        },
        { source: "run", mode: config.mode, threshold: config.threshold, decision: "blocked" }
      );
      console.error("Interactive confirmation required. Re-run with --yes to execute non-interactively.");
      process.exit(1);
    }

    if (!autoApprove) {
      const confirmed = await promptYesNo("Execute downloaded script now? [y/N] ");
      if (!confirmed) {
        logAuditDecision(
          runCommand,
          {
            blocked: true,
            reason: "REMOTE SCRIPT EXECUTION CANCELLED",
            suggestion: "Execution cancelled by user.",
            rule: "RemoteRun",
          },
          { source: "run", mode: config.mode, threshold: config.threshold, decision: "blocked" }
        );
        process.exit(2);
      }
    }

    const runDir = join(homedir(), ".shellshield", "tmp");
    mkdirSync(runDir, { recursive: true });
    const tempPath = join(runDir, `run-${Date.now()}-${Math.random().toString(16).slice(2)}.sh`);
    writeFileSync(tempPath, script, "utf8");

    let exitCode = 1;
    try {
      const proc = Bun.spawnSync({
        cmd: ["bash", tempPath],
        stdin: "inherit",
        stdout: "inherit",
        stderr: "inherit",
      });
      exitCode = proc.exitCode ?? 1;
    } finally {
      try {
        unlinkSync(tempPath);
      } catch {
        // ignore cleanup failures
      }
    }

    const details = `sha256=${scriptHash}; risk=${risk.score}; findings=${findings.length}`;
    if (exitCode === 0) {
      logAuditDecision(
        runCommand,
        { blocked: false, reason: "REMOTE SCRIPT EXECUTED", suggestion: details, rule: "RemoteRun" },
        { source: "run", mode: config.mode, threshold: config.threshold, decision: "approved" }
      );
      process.exit(0);
    }

    logAuditDecision(
      runCommand,
      {
        blocked: false,
        reason: `REMOTE SCRIPT EXIT CODE ${exitCode}`,
        suggestion: details,
        rule: "RemoteRun",
      },
      { source: "run", mode: config.mode, threshold: config.threshold, decision: "warn" }
    );
    process.exit(exitCode);
  },
};
