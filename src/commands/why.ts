import { existsSync } from "node:fs";
import { CommandHandler } from "./types";
import { auditLogPath, readLastTriggeredAuditEntry } from "./shared/audit-log";

export const handler: CommandHandler = {
  run(): void {
    const path = auditLogPath();
    if (!existsSync(path)) {
      console.log(`No audit log found at: ${path}`);
      process.exit(0);
    }

    const entry = readLastTriggeredAuditEntry(path);
    if (!entry) {
      console.log("No triggered rules found in audit log yet.");
      console.log(`Log: ${path}`);
      process.exit(0);
    }

    const decision = entry.decision || (entry.blocked ? "blocked" : "allowed");
    const reason = entry.reason || "N/A";
    const suggestion = entry.suggestion || "N/A";
    const command = entry.command || "N/A";

    console.log("ShellShield Why");
    console.log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    if (entry.timestamp) console.log(`Timestamp: ${entry.timestamp}`);
    console.log(`Decision: ${decision}`);
    if (entry.mode) console.log(`Mode: ${entry.mode}`);
    if (entry.source) console.log(`Source: ${entry.source}`);
    if (entry.rule) console.log(`Rule: ${entry.rule}`);
    console.log(`Reason: ${reason}`);
    console.log(`Suggestion: ${suggestion}`);
    console.log(`Command: ${command}`);
    console.log(`Log: ${path}`);
    process.exit(0);
  },
};
