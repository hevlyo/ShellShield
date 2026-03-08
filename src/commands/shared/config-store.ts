import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { homedir } from "node:os";
import { Config } from "../../types";

export type ShellShieldMode = Config["mode"];

export function userConfigPath(): string {
  return join(homedir(), ".shellshield.json");
}

function readUserConfig(path: string): Record<string, unknown> {
  if (!existsSync(path)) return {};
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8"));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    return {};
  }
  return {};
}

function writeUserConfig(path: string, content: Record<string, unknown>): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(content, null, 2) + "\n", "utf8");
}

export function persistMode(mode: ShellShieldMode): string {
  const path = userConfigPath();
  const cfg = readUserConfig(path);
  cfg.mode = mode;
  writeUserConfig(path, cfg);
  return path;
}
