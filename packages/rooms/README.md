# @p2party/rooms

Member-hosted WebRTC rooms. People join by invitation link or by room words and a PIN. The members keep the roster, and each recipient gets a separately encrypted copy of a message or file.

```sh
npm install @p2party/rooms
```

[Complete API reference](https://github.com/p2party/p2party-js/blob/master/packages/rooms/API.md) · [Source](https://github.com/p2party/p2party-js/tree/master/packages/rooms/src)

## How peers connect

A room has a coordinator elected from its members. A founder starts the first roster. A private link can introduce a guest through stores and, if that takes too long, through its backup signaling door. Words and a PIN go straight to their signaling door. The members authenticate the guest and certify its seat. Signaling helps establish the connection. Live room text and file data travel on WebRTC data channels.

A member connects to the coordinator and may open direct links to other members. If a pair cannot connect directly, a member can forward their recipient-encrypted envelopes. A TURN server can carry packets for an eligible WebRTC link. TURN sees network addresses, times and traffic volumes. A forwarding member and a TURN server perform different jobs. The app chooses its invitation route, address-lookup consent and recovery policy. [Connection and relay rules](https://github.com/p2party/p2party-js/blob/master/docs/one-room.md#r1-for-every-member-and-every-link)

### Store and recover offline texts

The source version supports [optional offline delivery](https://github.com/p2party/p2party-js/blob/master/docs/room-api.md#offline-text-delivery) in `createDynamicGroup`. Supply a per-room `GroupReload` through `storage` and set `textBoard` to `[createTextBoard(firstOrigin), createTextBoard(secondOrigin)]` using trusted HTTPS origins. A single board is also supported. Omit the option to keep queued texts local until members reconnect. Pick an appropriate vault lifetime and keep the single-use return claim safe. The client must restore the same seat to decrypt earlier texts.

- Compatible members exchange signed, directional 32-byte secrets through live hybrid envelopes. Each stored copy uses a fresh 32-byte salt and a random 12-byte IV. HKDF-SHA-512 binds the AES-256-GCM key to the room and ordered pair. The encrypted body carries the original signed text, expiry and up to 32 intervening membership certificates. Longer histories may need a live sync. The original signature, recipient membership, expiry and replay checks apply before `onMessage`. Secrets are wrapped in the local vault. Compromise of one secret can expose past copies for that direction.
- Unreachable recipients appear in `pendingTexts[].waiting`. Its `stored` subset has been accepted by every configured board and still awaits live receipts. Exact ciphertexts are reused on retries. Live texts and key offers remain padded. Offline copies have no padding, cover posts, public identifiers or targeted reads. Every reader scans public batches. Servers observe request IPs, timing, sizes and replica equality. Publication and pickup are best effort and subject to capacity and 24-hour expiry.
- After successful pickup, the recipient sends a one-use deletion proof to both boards, even when the author is offline. The author can also clear the copy after a verified live receipt. Operators can associate the caller’s IP with this particular copy. A compact public mark lasts through the original expiry to prevent replay and let returning volunteers purge their caches.
- With `volunteerTexts: true`, a browser retains up to 512 copies or 8 MiB per room and passes them to returning direct peers. The board and volunteer never receive decryption credentials for the copies they store.
- Optional `textAlerts.ticket()` supplies a short-lived opaque ticket carried inside an authenticated offer. `textAlerts.notify(ticket)` requests a generic wakeup after a store accepts an offline copy. A relay can correlate the requesting IP with the destination endpoint. Ask for consent before enabling this path. No alert is proof of a message.

Run `tests/browser/roomOfflineText.browser.mjs` from the SDK root with Bun and Playwright for two-replica delivery, volunteer-only pickup and alerts.

### Recover a room when a phone changes networks

With `recovery: true`, two members can use their surviving peer connections to negotiate a fresh direct WebRTC connection. If Alice and Bob share two rooms and their connection in A breaks, a live connection in B can carry encrypted setup records for A. Each endpoint must prove it holds the original A session key before it receives a description. Room A authenticates the new connection against its certified members. Text, files and receipts stay in the room that created them.

The SDK first tries surviving direct control channels and other reachable members. It can reuse a previously permitted relayed connection for setup, use a previously contacted introduction or door service, and ask an eligible TURN operator for a short-lived signaling channel. An eligible room link can carry encrypted content through TURN when direct recovery fails. The SDK keeps checking for a direct path and returns the grant when it can switch. Shared-room recovery requires compatible clients, active same-origin browser contexts on each device, and a surviving route. Mobile browsers can suspend a background tab.

For a returning guest or host, applications can enable `fastGuestReload` after explaining that the signaling operator can associate the returning member’s current IP with the room. The SDK tries an eligible signaling door first, with a bounded wait before the blind introduction. With the option off, an ordinary guest reload starts with the blind introduction. A member can only use signaling operators it previously contacted for this room.

```js
// Keep one handle and one outbox view per room. The callback runs after
// the SDK has queued the text for this room's original recipients.
export async function sendRoomText(room, state, text, showQueued) {
  if (!state.canQueueText) return false;
  await room.send(text, (id) => showQueued(id));
  return true;
}
```

Use `onState` to render `recoveryStage` while reconnecting and `recovering` for individual members while the rest of the room is reachable. `pendingTexts` identifies recipients still to confirm each text. `unconfirmedTexts` records an original recipient leaving before confirmation. `canSend` means at least one recipient is reachable now. A room with only its founder keeps a draft in the application until someone joins. [Room API and delivery semantics](https://github.com/p2party/p2party-js/blob/master/docs/room-api.md)

## Connect two browsers with your own invitation carrier

A classroom or Matrix client can hand the invitation and reply across its existing authenticated channel. The three functions below run in the respective browser tabs. Create the founder with `founder: true` and create the guest with the same `groupId`. Each app first configures its signer and WASM loader as in the two-browser example. Bind each contact card to the intended peer before passing it to the SDK.

```js
// Founder's tab. Deliver the returned offer to the invited guest.
export const inviteGuest = (founder) => founder.createInvite();

// Guest's tab. Return this answer to the founder through the carrier.
export const answerFounder = (guest, offer, trustedFounderCard) =>
  guest.answerInvite(offer, trustedFounderCard);

// Founder's tab. The guest proves its seat over the new connection.
export const admitGuest = (founder, answer, trustedGuestCard) =>
  founder.acceptAnswer(answer, trustedGuestCard);
```

The carrier handles these setup records. After both tabs report the other member and `canSend`, each has its own `room` handle. Register `onMessage` and `onFile` before connecting. A WebRTC-backed whiteboard can use that handle to broadcast its drawing updates and distribute an exported image. [Complete words-and-PIN application](https://p2party.com/developers/#send-a-message-between-two-browsers)

[Room benchmarks](https://github.com/p2party/p2party-js/blob/master/docs/benchmarks.md#peer-to-peer-room-networking) include admission, text delivery and a verified file transfer.

## Build a room

The [two-browser example](https://p2party.com/developers/#send-a-message-between-two-browsers) contains the entire page, including its signer and operator configuration. The first browser creates a room. The second joins with its words and PIN. Both send a greeting when the second member arrives.

After configuring the signer and WASM loader, start the founder’s room in a browser. Supply a directory of operators if you want to open a words-and-PIN door.

```js
import { createDynamicGroup, newDynamicGroupId } from "@p2party/rooms";

const room = await createDynamicGroup({
  groupId: newDynamicGroupId(),
  founder: true,
  onMessage: ({ text }) => console.log(text),
});
```

For a join form, the `/words` entry completes the invitation words locally.

```js
import { suggestRoomWords } from "@p2party/rooms/words";

console.log(suggestRoomWords("aban", 3)); // ["abandon"]
```

| Operation                                        | Entry point                        |
| ------------------------------------------------ | ---------------------------------- |
| Configure the signer and WASM loader             | `configureRoom`                    |
| Start a room                                     | `createDynamicGroup`               |
| Join an existing room                            | `joinByLink` or `enterThroughDoor` |
| Remove the identity and room data on this device | `purge`                            |

## Add text and files to an existing interface

A shared whiteboard or classroom app can supply its own interface and use a room just for delivery and membership. The room needs a browser with WebRTC and a configured signing provider. Applications set up invitations and decide when to contact an operator. Members who connect directly can see their peers’ network addresses.

```js
export async function sendAttachment(room, file, signal, onConfirmedBytes) {
  await room.send(file.name);
  await room.sendFile(file, signal, onConfirmedBytes);
}
```

Call these methods once the latest `onState` report says `canSend`. Register `onMessage` and `onFile` when creating the room to update the application as text or file progress arrives. Pass an `AbortSignal` from your upload UI to cancel a transfer. For a deliberate departure, await `room.leave()`. `room.close()` tears down the local instance. `purge()` erases persisted identity and room data on the origin and belongs behind an explicit user action.

The application owns the invitation flow. `joinByLink` handles a private link, `enterThroughDoor` handles typed words and a PIN, and `GroupReload` handles a returning member's seat. Applications that need only a pairwise stream can use the transport-independent session package.

## Adaptive encrypted calls

Set `adaptiveMedia: true` in `createDynamicGroup` to enable encrypted RTP between direct room members who both support it. Each person activates voice and camera separately. A microphone-only call negotiates audio. A peer can also accept one incoming share without opening a capture device. Show the authenticated offers from `calls.snapshot().offers` and call `calls.setListening(kind, peer, true)` from the Watch or Listen action. Pass `false` to stop. A media connection starts once one side is sharing and the other has opted in for that medium.

The SDK uses each recipient’s existing room envelope to deliver a separate media key for each direction and capture. The key authenticates the negotiated description and capture generations. A worker encrypts each encoded frame with AES-256-GCM before WebRTC transports it. Opus carries voice and VP8 carries video. Show an incoming stream by assigning `stream.mediaStream` to the player’s `srcObject` when present. The recorded call path, which travels on the room’s data channel, supplies `stream.url`. Pass the current `stream.url` back to `setPlaying` for either path.

Live audio and video are not padded on either path, so both expose timing and sizes. Without `adaptiveMedia`, with older peers, across member-forwarded routes, or when the adaptive path fails, the SDK records the capture in short chunks, seals each for its recipient and sends it unpadded on the room’s data channel. Texts, files and door secrets still fill 65,490-byte cells. Each recipient has independent video limits. Persistent congestion reduces resolution and frame rate. With speech active, it can also pause the camera, then probe for recovery. A receiving UI can show `stream.paused` during that interval.

## Connection status

When a tab returns from the background, the room checks the existing peer connection. An unanswered check starts recovery. Members who can still reach one another keep sending. A web app can use the same receipt and queue controls during a phone’s network change.

The SDK reports connection steps and failures as codes. Use `problemOf(error)` to identify a failure and `retryHelps(problem)` to decide whether to offer another attempt. The application supplies the text its users see.

## Across a reload

`GroupReload` snapshots a member's seat and `restore` consumes its claim once. The application chooses a lifetime and where to keep the claim. Treat the claim and key as credentials. To go offline, save the latest checkpoint with the claim before calling `room.close()` and `vault.close(true)`. To leave, request departure with `room.leave()` and remove the saved claim and vault when the member gives up the seat. The [room API](https://github.com/p2party/p2party-js/blob/master/docs/room-api.md#retry-and-return) covers recovery and rejoining.

## Without a bundler

<details>
<summary>Show the browser import map</summary>

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/rooms": "https://cdn.p2party.com/rooms@0.1.10/rooms.mjs",
      "@p2party/rooms/words": "https://cdn.p2party.com/rooms@0.1.10/words.mjs",
      "@p2party/net": "https://cdn.p2party.com/net@0.1.2/net.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.5/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.5/protocol.mjs",
      "@p2party/session": "https://cdn.p2party.com/session@0.1.2/session.mjs",
      "@p2party/session/internal": "https://cdn.p2party.com/session@0.1.2/internal.mjs"
    }
  }
</script>
<script type="module">
  import * as rooms from "@p2party/rooms";
  import { suggestRoomWords } from "@p2party/rooms/words";
</script>
```

</details>

[Room API](https://github.com/p2party/p2party-js/blob/master/docs/room-api.md) · [Protocol design](https://github.com/p2party/p2party-js/blob/master/docs/one-room.md) · [Changelog](https://github.com/p2party/p2party-js/blob/master/packages/rooms/CHANGELOG.md) · [Apache 2.0](https://github.com/p2party/p2party-js/blob/master/LICENSE.md)
