import { getConfiguration } from "../config";
import { scoreUrlRisk } from "../security/validators";
import { CommandHandler } from "./types";

export const handler: CommandHandler = {
  run(args: string[]): void {
    const idx = args.indexOf("--score");
    const url = args[idx + 1];
    if (!url) {
      console.error("Usage: shellshield --score <url>");
      process.exit(1);
    }

    const config = getConfiguration();
    const result = scoreUrlRisk(url, config.trustedDomains);
    if (args.includes("--json")) {
      console.log(JSON.stringify(result));
    } else {
      console.log(`Score: ${result.score}/100`);
      console.log(`Trusted: ${result.trusted ? "yes" : "no"}`);
      if (result.reasons.length > 0) {
        console.log("Reasons:");
        for (const reason of result.reasons) {
          console.log(`- ${reason}`);
        }
      }
    }
    process.exit(0);
  },
};
