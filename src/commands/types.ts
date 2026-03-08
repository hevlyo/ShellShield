export interface CommandHandler {
  run(args: string[]): Promise<void> | void;
}
