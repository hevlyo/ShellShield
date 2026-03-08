import { getConfiguration } from "../config";
import { hasBypassPrefix } from "../utils/bypass";
import { CommandHandler } from "./types";
import { checkAndAuditCommand } from "./shared/checking";

export const handler: CommandHandler = {
  async run(): Promise<void> {
    try {
      const input = await Bun.stdin.text();
      if (!input) process.exit(0);

      const config = getConfiguration();
      const lines = input.split(/\r?\n/);
      for (const line of lines) {
        const command = line.trim();
        if (!command || hasBypassPrefix(command)) continue;

        const ok = await checkAndAuditCommand(command, config, "paste");
        if (!ok) process.exit(2);
      }

      process.exit(0);
    } catch (error) {
      if (process.env.DEBUG) console.error(error);
      process.exit(0);
    }
  },
};
