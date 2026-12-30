import type { GroupReload, SavedChatMessage } from "./groupReload";

export type GroupChatMessage = {
  id: number;
  sender: string;
  mine: boolean;
  text: string;
  attachment?: { file: File; mimeType: string };
  transferId?: string;
};

/** Messages belong to this open conversation. Appending keeps earlier entries in place. */
export class PrivateGroupChatHistory {
  readonly #messages: GroupChatMessage[] = [];
  readonly #files = new Set<string>();
  #pending = new Map<number, SavedChatMessage>();

  /** Restore row positions and transfer IDs before any attachment reads.
   * A missing earlier save must not change later rows' storage keys. */
  restore(rows: readonly SavedChatMessage[]) {
    this.clear();
    let total = 0;
    for (const row of rows) {
      const { attachment, ...message } = row;
      if (
        !Number.isInteger(message.id) ||
        message.id < 1 ||
        message.id >= 2 ** 32
      )
        throw RangeError("Invalid saved message position.");
      total = Math.max(total, message.id);
      if (message.transferId) this.#files.add(message.transferId);
      if (attachment) this.#pending.set(message.id, row);
      else this.#messages[message.id - 1] = message;
    }
    this.#messages.length = total;
    return total;
  }

  /** Load just the visible attachments, one at a time for sliced files.
   * An unavailable file stays retryable when the reader revisits its page. */
  async loadWindow(
    vault: Pick<GroupReload, "readMessage">,
    start: number,
    end: number,
    signal: AbortSignal,
  ) {
    let failed = false;
    const pending = this.#pending;
    const limit = Math.min(end, this.#messages.length);
    for (let i = Math.max(0, start); i < limit; i++) {
      if (signal.aborted || this.#pending !== pending || !pending.size) break;
      const row = pending.get(i + 1);
      if (!row) continue;
      try {
        const message = await vault.readMessage(row, signal);
        if (signal.aborted || this.#pending !== pending) break;
        this.#messages[i] = message;
        pending.delete(i + 1);
      } catch {
        if (!signal.aborted) failed = true;
      }
    }
    return { failed };
  }

  append(message: Omit<GroupChatMessage, "id">): number {
    if (message.transferId) this.#files.add(message.transferId);
    return this.#messages.push({ ...message, id: this.#messages.length + 1 });
  }
  hasFile(id: string) {
    return this.#files.has(id);
  }

  /** Rows ready to render. Files pending loadWindow keep their positions. */
  window(start: number, end: number): readonly GroupChatMessage[] {
    return this.#messages.slice(start, end).filter(Boolean);
  }

  clear(): void {
    this.#messages.length = 0;
    this.#files.clear();
    this.#pending = new Map();
  }
}
