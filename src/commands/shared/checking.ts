import { createInterface } from "node:readline";
import { checkDestructive } from "../../parser/analyzer";
import { logAuditAllowed, logAuditDecision } from "../../audit";
import { Config } from "../../types";
import { formatBlockedMessage } from "../../ui/terminal";

async function promptConfirmation(command: string, reason: string): Promise<boolean> {
  if (!process.stdin.isTTY) return false;

  const rl = createInterface({
    input: process.stdin,
    output: process.stderr,
  });

  return new Promise((resolve) => {
    const promptMsg = `\n⚠️  ShellShield ALERT: ${reason}\n   Command: ${command}\n   Are you sure you want to execute this? [y/N] `;
    rl.question(promptMsg, (answer) => {
      rl.close();
      const lower = answer.toLowerCase();
      resolve(lower === "y" || lower === "yes");
    });
  });
}

function showBlockedMessage(reason: string, suggestion: string): void {
  console.error(formatBlockedMessage(reason, suggestion, process.stderr.isTTY));
}

export async function checkAndAuditCommand(
  command: string,
  config: Config,
  source: "check" | "paste" | "stdin"
): Promise<boolean> {
  const result = checkDestructive(command, 0, config);
  if (result.blocked) {
    if (config.mode === "permissive") {
      const warningHeader = `⚠️  ShellShield WARNING: Command '${command}' would be blocked in enforce mode.`;
      console.error(
        `${warningHeader}\n` +
          `Reason: ${result.reason}\n` +
          `Suggestion: ${result.suggestion}`
      );
      logAuditDecision(
        command,
        { ...result, blocked: false },
        { source, mode: config.mode, threshold: config.threshold, decision: "warn" }
      );
      return true;
    }

    if (config.mode === "interactive") {
      const confirmed = await promptConfirmation(command, result.reason);
      if (confirmed) {
        logAuditDecision(
          command,
          { ...result, blocked: false },
          { source, mode: config.mode, threshold: config.threshold, decision: "approved" }
        );
        const msg = "Approved. Command will execute.";
        const tty = process.stderr.isTTY;
        console.error(tty ? `\x1b[32m${msg}\x1b[0m` : msg);
        return true;
      }
    }

    logAuditDecision(command, result, {
      source,
      mode: config.mode,
      threshold: config.threshold,
      decision: "blocked",
    });
    showBlockedMessage(result.reason, result.suggestion);
    return false;
  }

  logAuditAllowed(command, { source, mode: config.mode, threshold: config.threshold });
  return true;
}
