import { homedir } from "node:os";
import { resolve } from "node:path";
import { getConfiguration } from "../config";
import { ShellContextSnapshot, parseTypeOutput, writeShellContextSnapshot } from "../shell-context";
import { CommandHandler } from "./types";
import { isSafeCommandName, parseCsvArg, runProbe } from "./shared/probe";

function defaultSnapshotPath(): string {
  return resolve(homedir(), ".shellshield", "shell-context.json");
}

function printSnapshotHelp(): void {
  console.log("ShellShield Shell Context Snapshot");
  console.log("Usage:");
  console.log("  shellshield --snapshot [--out <path>] [--commands <csv>] [--shell <path>]");
  console.log("");
  console.log("Env:");
  console.log("  SHELLSHIELD_CONTEXT_PATH=<path>   Enable alias/function safety checks");
  console.log("");
  console.log("Example:");
  console.log("  shellshield --snapshot --out ~/.shellshield/shell-context.json --commands ls,rm,git");
}

export const handler: CommandHandler = {
  run(args: string[]): void {
    if (args.includes("--help") || args.includes("-h")) {
      printSnapshotHelp();
      process.exit(0);
    }

    const config = getConfiguration();
    const outIdx = args.indexOf("--out");
    const outPath = outIdx !== -1 ? args[outIdx + 1] : "";
    const shellIdx = args.indexOf("--shell");
    const shellArg = shellIdx !== -1 ? args[shellIdx + 1] : "";
    const commandsIdx = args.indexOf("--commands");
    const commandsArg = commandsIdx !== -1 ? args[commandsIdx + 1] : "";

    const shell = (shellArg && shellArg.trim()) || process.env.SHELL || "/bin/bash";
    const safeShell = /^[A-Za-z0-9_./-]+$/.test(shell) ? shell : "/bin/bash";

    const common = [
      "ls",
      "rm",
      "mv",
      "cp",
      "cat",
      "grep",
      "find",
      "xargs",
      "git",
      "curl",
      "wget",
      "sh",
      "bash",
      "zsh",
    ];
    const requested = parseCsvArg(commandsArg);
    const cmdList = (requested.length > 0 ? requested : [...config.blocked, ...common])
      .map((command) => command.trim())
      .filter((command) => isSafeCommandName(command));

    const uniq = Array.from(new Set(cmdList.map((command) => command.toLowerCase())));
    const entries: ShellContextSnapshot["entries"] = {};

    for (const command of uniq) {
      const probe = runProbe([safeShell, "-ic", `type ${command} 2>/dev/null`]);
      if (!probe.out) continue;
      entries[command] = parseTypeOutput(probe.out);
    }

    const snapshot: ShellContextSnapshot = {
      version: 1,
      generatedAt: new Date().toISOString(),
      shell: safeShell,
      entries,
    };

    const finalOut = outPath && outPath.trim().length > 0 ? outPath.trim() : defaultSnapshotPath();
    writeShellContextSnapshot(finalOut, snapshot);
    console.log(finalOut);
    process.exit(0);
  },
};
