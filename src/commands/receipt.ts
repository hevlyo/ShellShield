import { existsSync } from "node:fs";
import { CommandHandler } from "./types";
import {
  auditLogPath,
  extractRunUrl,
  isRunReceiptEntry,
  readAuditEntries,
} from "./shared/audit-log";

export const handler: CommandHandler = {
  run(args: string[]): void {
    const path = auditLogPath();
    if (!existsSync(path)) {
      console.log(`No audit log found at: ${path}`);
      process.exit(0);
    }

    const entries = readAuditEntries(path).filter(isRunReceiptEntry);
    if (entries.length === 0) {
      console.log("No run receipts found yet.");
      console.log("Run a script first: shellshield --run <url>");
      console.log(`Log: ${path}`);
      process.exit(0);
    }

    const json = args.includes("--json");
    const list = args.includes("--list");
    const countIdx = args.indexOf("--count");
    const rawCount = countIdx !== -1 ? Number.parseInt(args[countIdx + 1] || "", 10) : 10;
    const count = Number.isFinite(rawCount) && rawCount > 0 ? Math.min(rawCount, 100) : 10;

    if (list) {
      const selected = entries.slice(-count).reverse();
      if (json) {
        console.log(JSON.stringify(selected, null, 2));
        process.exit(0);
      }

      console.log("ShellShield Receipts");
      console.log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
      for (const entry of selected) {
        const decision = entry.decision || (entry.blocked ? "blocked" : "allowed");
        const url = extractRunUrl(entry.command) || "(unknown url)";
        const timestamp = entry.timestamp || "(no timestamp)";
        console.log(`- ${timestamp}  ${decision}  ${url}`);
      }
      console.log(`Log: ${path}`);
      process.exit(0);
    }

    const entry = entries[entries.length - 1];
    if (json) {
      console.log(JSON.stringify(entry, null, 2));
      process.exit(0);
    }

    const decision = entry.decision || (entry.blocked ? "blocked" : "allowed");
    const url = extractRunUrl(entry.command) || "(unknown url)";

    console.log("ShellShield Receipt");
    console.log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    if (entry.id) console.log(`ID: ${entry.id}`);
    if (entry.timestamp) console.log(`Timestamp: ${entry.timestamp}`);
    console.log(`URL: ${url}`);
    console.log(`Decision: ${decision}`);
    if (entry.mode) console.log(`Mode: ${entry.mode}`);
    if (entry.source) console.log(`Source: ${entry.source}`);
    if (entry.rule) console.log(`Rule: ${entry.rule}`);
    if (entry.reason) console.log(`Reason: ${entry.reason}`);
    if (entry.suggestion) console.log(`Details: ${entry.suggestion}`);
    console.log(`Log: ${path}`);
    process.exit(0);
  },
};
