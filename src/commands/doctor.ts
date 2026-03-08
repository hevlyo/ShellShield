import { CommandHandler } from "./types";
import { runProbe } from "./shared/probe";

export const handler: CommandHandler = {
  run(): void {
    const shell = process.env.SHELL || "";
    const hasTrashPut = runProbe(["bash", "-lc", "command -v trash-put"]).ok;
    const hasTrash = runProbe(["bash", "-lc", "command -v trash"]).ok;
    const hasGioTrash = runProbe(["bash", "-lc", "command -v gio"]).ok;

    console.log("ShellShield Doctor");
    console.log("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    console.log(`Shell: ${shell || "(unknown)"}`);
    console.log(`Mode: ${process.env.SHELLSHIELD_MODE || "(default)"}`);
    console.log("\nSafer delete command:");
    if (hasTrashPut) {
      console.log("- trash-put (recommended)");
    } else if (hasTrash) {
      console.log("- trash");
    } else if (hasGioTrash) {
      console.log("- gio trash");
    } else {
      console.log("- (none found) install trash-cli or use gio trash");
    }

    if (shell) {
      const typeRm = runProbe(["bash", "-lc", `${shell} -ic 'type rm 2>/dev/null'`]).out;
      if (typeRm) {
        console.log("\nShell context (rm):");
        console.log(typeRm.split("\n")[0]);
        console.log("Note: ShellShield analyzes the raw command; alias/function bodies may not be visible.");
      }
    }

    process.exit(0);
  },
};
