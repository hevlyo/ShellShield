import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const PROJECT_ROOT = join(import.meta.dir, "..");
const CLI_PATH = join(PROJECT_ROOT, "src", "index.ts");
const BUN_PATH = process.execPath;

function runCli(args: string[], cwd: string) {
  const proc = Bun.spawnSync({
    cmd: [BUN_PATH, "run", CLI_PATH, ...args],
    cwd,
    env: {
      ...process.env,
      BUN_COVERAGE: "0",
      DEBUG: "1",
      HOME: cwd,
      INIT_CWD: cwd,
      PWD: cwd,
      SHELLSHIELD_AUDIT_DISABLED: "1",
    },
  });

  return {
    exitCode: proc.exitCode,
    stdout: proc.stdout?.toString() ?? "",
    stderr: proc.stderr?.toString() ?? "",
  };
}

function countInvalidConfigWarnings(stderr: string): number {
  return stderr.split("Invalid config at").length - 1;
}

describe("CLI startup optimizations", () => {
  test("--check loads config once on the hot path", () => {
    const tempDir = mkdtempSync(join(tmpdir(), "shellshield-cli-opt-"));
    try {
      writeFileSync(join(tempDir, ".shellshield.json"), JSON.stringify({ threshold: "bad" }));

      const result = runCli(["--check", "ls -la"], tempDir);
      expect(result.exitCode).toBe(0);
      expect(countInvalidConfigWarnings(result.stderr)).toBe(1);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("--init does not load configuration", () => {
    const tempDir = mkdtempSync(join(tmpdir(), "shellshield-cli-opt-"));
    try {
      writeFileSync(join(tempDir, ".shellshield.json"), JSON.stringify({ threshold: "bad" }));

      const result = runCli(["--init"], tempDir);
      expect(result.exitCode).toBe(0);
      expect(countInvalidConfigWarnings(result.stderr)).toBe(0);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("--why does not load configuration", () => {
    const tempDir = mkdtempSync(join(tmpdir(), "shellshield-cli-opt-"));
    try {
      writeFileSync(join(tempDir, ".shellshield.json"), JSON.stringify({ threshold: "bad" }));

      const result = runCli(["--why"], tempDir);
      expect(result.exitCode).toBe(0);
      expect(countInvalidConfigWarnings(result.stderr)).toBe(0);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
