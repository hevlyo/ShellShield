import { getConfiguration } from "../config";
import { hasBypassPrefix } from "../utils/bypass";
import { CommandHandler } from "./types";
import { checkAndAuditCommand } from "./shared/checking";

export const handler: CommandHandler = {
  async run(args: string[]): Promise<void> {
    const cmdIdx = args.indexOf("--check");
    const command = args[cmdIdx + 1];
    if (!command) process.exit(0);

    if (hasBypassPrefix(command)) {
      process.exit(0);
    }

    const config = getConfiguration();
    const ok = await checkAndAuditCommand(command, config, "check");
    process.exit(ok ? 0 : 2);
  },
};
