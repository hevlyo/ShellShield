import { createInterface } from "node:readline";
import { getConfiguration } from "../config";
import { Config } from "../types";
import { CommandHandler } from "./types";
import { persistMode, ShellShieldMode, userConfigPath } from "./shared/config-store";

const MODE_CHOICES: ShellShieldMode[] = ["enforce", "interactive", "permissive"];

function isValidMode(value: string): value is ShellShieldMode {
  return MODE_CHOICES.includes(value as ShellShieldMode);
}

function parseModeSelectionInput(input: string, current: ShellShieldMode): ShellShieldMode | null {
  const normalized = input.trim().toLowerCase();
  if (!normalized) return current;
  if (normalized === "1") return "enforce";
  if (normalized === "2") return "interactive";
  if (normalized === "3") return "permissive";
  if (isValidMode(normalized)) return normalized;
  return null;
}

async function promptModeSelection(current: ShellShieldMode): Promise<ShellShieldMode> {
  const rl = createInterface({
    input: process.stdin,
    output: process.stderr,
  });

  try {
    const menu =
      "\nShellShield Mode Selector\n" +
      "1) enforce (recommended)\n" +
      "2) interactive\n" +
      "3) permissive\n" +
      `Current: ${current}\n`;

    while (true) {
      const answer = await new Promise<string>((resolve) => {
        rl.question(`${menu}Choose [1-3] (Enter keeps current): `, resolve);
      });

      const selected = parseModeSelectionInput(answer, current);
      if (selected) return selected;
      console.error("Invalid option. Use 1, 2, 3, or mode name.");
    }
  } finally {
    rl.close();
  }
}

function printModeHelp(): void {
  console.log("Usage:");
  console.log("  shellshield --mode");
  console.log("  shellshield --mode <enforce|interactive|permissive>");
  console.log("  shellshield --select-mode");
}

function handleMode(args: string[], config: Config): void {
  const idx = args.indexOf("--mode");
  const value = idx !== -1 ? args[idx + 1] : "";

  if (value && !value.startsWith("--")) {
    const mode = value.trim().toLowerCase();
    if (!isValidMode(mode)) {
      console.error(`Invalid mode: ${value}`);
      printModeHelp();
      process.exit(1);
    }
    const path = persistMode(mode);
    console.log(`Mode updated: ${mode}`);
    console.log(`Saved to: ${path}`);
    process.exit(0);
  }

  console.log(`Current mode: ${config.mode}`);
  if (process.env.SHELLSHIELD_MODE) {
    console.log("Source: SHELLSHIELD_MODE (env override)");
  } else {
    console.log(`Source: ${userConfigPath()} or default`);
  }
  printModeHelp();
  process.exit(0);
}

async function handleSelectMode(config: Config): Promise<void> {
  if (!process.stdin.isTTY || !process.stderr.isTTY) {
    console.error("Mode selector requires an interactive TTY.");
    printModeHelp();
    process.exit(1);
  }

  const selected = await promptModeSelection(config.mode);
  const path = persistMode(selected);
  console.log(`Mode updated: ${selected}`);
  console.log(`Saved to: ${path}`);
  process.exit(0);
}

export const handler: CommandHandler = {
  async run(args: string[]): Promise<void> {
    const config = getConfiguration();

    if (args.includes("--select-mode")) {
      await handleSelectMode(config);
      return;
    }

    handleMode(args, config);
  },
};
