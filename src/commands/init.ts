import { resolve } from "node:path";
import { SHELL_TEMPLATES } from "../integrations/templates";
import { CommandHandler } from "./types";

interface InitCommandContext {
  invokePosix: string;
  invokeFish: string;
  invokePwsh: string;
  availablePosix: string;
  availableFish: string;
  availablePwsh: string;
}

function quotePosix(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function quotePwsh(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

function looksLikeBundledPath(path: string): boolean {
  return path.includes("/$bunfs/") || path.includes("\\$bunfs\\");
}

function resolveInitCommandContext(): InitCommandContext {
  const scriptPath = process.argv[1] || "";

  if (scriptPath && looksLikeBundledPath(scriptPath)) {
    const executable = resolve(process.cwd(), process.execPath || process.argv[0]);
    const posixPath = quotePosix(executable);
    const pwshPath = quotePwsh(executable);
    return {
      invokePosix: posixPath,
      invokeFish: posixPath,
      invokePwsh: `& ${pwshPath}`,
      availablePosix: `[ -x ${posixPath} ]`,
      availableFish: `test -x ${posixPath}`,
      availablePwsh: `Test-Path -LiteralPath ${pwshPath}`,
    };
  }

  if (scriptPath) {
    const posixScript = quotePosix(scriptPath);
    const pwshScript = quotePwsh(scriptPath);
    return {
      invokePosix: `bun run ${posixScript}`,
      invokeFish: `bun run ${posixScript}`,
      invokePwsh: `bun run ${pwshScript}`,
      availablePosix: "command -v bun >/dev/null 2>&1",
      availableFish: "type -q bun",
      availablePwsh: "Get-Command bun -ErrorAction SilentlyContinue",
    };
  }

  const fallback = "shellshield";
  return {
    invokePosix: fallback,
    invokeFish: fallback,
    invokePwsh: fallback,
    availablePosix: "command -v shellshield >/dev/null 2>&1",
    availableFish: "type -q shellshield",
    availablePwsh: "Get-Command shellshield -ErrorAction SilentlyContinue",
  };
}

export const handler: CommandHandler = {
  run(): void {
    const shellPath = process.env.SHELL || "";
    const fallbackShell =
      !shellPath && (process.env.PSModulePath || process.env.ComSpec) ? "powershell" : "bash";
    const shellNameRaw = shellPath.split(/[\\/]/).pop() || fallbackShell;
    const shellName = shellNameRaw.replace(/\.exe$/i, "").toLowerCase();

    let templateKey = "bash";
    if (shellName === "zsh") templateKey = "zsh";
    else if (shellName === "fish") templateKey = "fish";
    else if (shellName === "pwsh" || shellName === "powershell") templateKey = "powershell";

    const template = SHELL_TEMPLATES[templateKey] || SHELL_TEMPLATES.bash;
    const initCmd = resolveInitCommandContext();
    const rendered = template
      .replaceAll("{{CLI_INVOKE_POSIX}}", initCmd.invokePosix)
      .replaceAll("{{CLI_INVOKE_FISH}}", initCmd.invokeFish)
      .replaceAll("{{CLI_INVOKE_PWSH}}", initCmd.invokePwsh)
      .replaceAll("{{CLI_AVAILABLE_POSIX}}", initCmd.availablePosix)
      .replaceAll("{{CLI_AVAILABLE_FISH}}", initCmd.availableFish)
      .replaceAll("{{CLI_AVAILABLE_PWSH}}", initCmd.availablePwsh);
    console.log(rendered);
    process.exit(0);
  },
};
