import { getConfiguration } from "../config";
import { ToolInput } from "../types";
import { hasBypassPrefix } from "../utils/bypass";
import { CommandHandler } from "./types";
import { checkAndAuditCommand } from "./shared/checking";

function parseCommandFromInput(input: string): string {
  try {
    const data: ToolInput = JSON.parse(input);
    return data.tool_input?.command ?? data.command ?? "";
  } catch {
    return input.trim();
  }
}

export const handler: CommandHandler = {
  async run(): Promise<void> {
    try {
      const input = await Bun.stdin.text();
      if (!input || input.trim() === "") process.exit(0);

      const command = parseCommandFromInput(input);
      if (!command || command.trim() === "" || hasBypassPrefix(command)) {
        process.exit(0);
      }

      const config = getConfiguration();
      const ok = await checkAndAuditCommand(command, config, "stdin");
      process.exit(ok ? 0 : 2);
    } catch (error) {
      if (process.env.DEBUG) console.error(error);
      process.exit(0);
    }
  },
};
