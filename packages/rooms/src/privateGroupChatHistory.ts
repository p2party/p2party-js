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

  append(message: Omit<GroupChatMessage, "id">): number {
    if (message.transferId) this.#files.add(message.transferId);
    return this.#messages.push({ ...message, id: this.#messages.length + 1 });
  }
  hasFile(id: string) {
    return this.#files.has(id);
  }

  window(start: number, end: number): readonly GroupChatMessage[] {
    return this.#messages.slice(start, end);
  }

  clear(): void {
    this.#messages.length = 0;
    this.#files.clear();
  }
}
