# Browser blind rendezvous trial

Two ephemeral peers given the same random capability discover one another through two separately keyed stores inside one tab. The clients run the prototype’s ordinary encrypted batches, identity checks and signed connection negotiation. The store transport passes real HTTP requests to the same handler the Bun store serves. Both peers must report matching channel and edge identifiers, opposite roles and reciprocal certificate fingerprints. The result contains only elapsed time and counts. Leaving or cancelling ends the trial.

The standard browser experiment stops after verified discovery. It makes no external store requests, opens no named room and measures neither wide-area privacy nor chat delivery. The two-browser harness exercises the subsequent WebRTC data channel. [Try it on p2party.com](https://p2party.com/session-lab/#blind-rendezvous) · [Two-browser experiment](../../docs/e2e/blind-two-store/README.md) · [Design and limitations](../../docs/blind-rendezvous-two-store-prototype.md)

Build the browser module with the repository’s pinned Bun. Supply the matching SDK WASM to `runBrowserTrial(wasm, signal, progress)`. Its `trialRoomPolicy` export describes the same immutable policy the pair driver uses.

```sh
bash examples/browser-rendezvous/build.sh /tmp/p2party-discovery.mjs
```
