import { isBypassEnabled } from "./utils/bypass";
import type { CommandHandler } from "./commands/types";

async function runHandler(
  loader: () => Promise<{ handler: CommandHandler }>,
  args: string[]
): Promise<void> {
  const { handler } = await loader();
  await handler.run(args);
}

export async function main(): Promise<void> {
  const args = process.argv.slice(2);

  if (isBypassEnabled(process.env.SHELLSHIELD_SKIP)) {
    process.exit(0);
  }

  if (args.includes("--init")) {
    return runHandler(() => import("./commands/init"), args);
  }

  if (args.includes("--stats")) {
    return runHandler(() => import("./commands/stats"), args);
  }

  if (args.includes("--why")) {
    return runHandler(() => import("./commands/why"), args);
  }

  if (args.includes("--receipt")) {
    return runHandler(() => import("./commands/receipt"), args);
  }

  if (args.includes("--mode")) {
    return runHandler(() => import("./commands/mode"), args);
  }

  if (args.includes("--select-mode")) {
    return runHandler(() => import("./commands/mode"), args);
  }

  if (args.includes("--doctor")) {
    return runHandler(() => import("./commands/doctor"), args);
  }

  if (args.includes("--score")) {
    return runHandler(() => import("./commands/score"), args);
  }

  if (args.includes("--run")) {
    return runHandler(() => import("./commands/run"), args);
  }

  if (args.includes("--snapshot")) {
    return runHandler(() => import("./commands/snapshot"), args);
  }

  if (args.includes("--paste")) {
    return runHandler(() => import("./commands/paste"), args);
  }

  if (args.includes("--check")) {
    return runHandler(() => import("./commands/check"), args);
  }

  return runHandler(() => import("./commands/stdin"), args);
}
