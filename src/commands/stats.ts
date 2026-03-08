import { printStats } from "../stats";
import { CommandHandler } from "./types";

export const handler: CommandHandler = {
  run(): void {
    printStats();
    process.exit(0);
  },
};
