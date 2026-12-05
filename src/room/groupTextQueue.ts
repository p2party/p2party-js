/** Serialize text deliveries until every requested recipient has settled. */
export class GroupTextQueue {
  private tail = Promise.resolve();
  private pending = 0;

  send(deliver: () => Promise<void>): Promise<void> {
    if (this.pending >= 8)
      return Promise.reject(Error("Wait for the queued messages to send."));
    this.pending++;
    const delivery = this.tail.then(deliver).finally(() => {
      this.pending--;
    });
    this.tail = delivery.catch(() => {});
    return delivery;
  }
}
