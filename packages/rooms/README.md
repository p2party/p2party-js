# @p2party/rooms

Member-hosted WebRTC rooms. People join by invitation link or by room words and a PIN. The members keep the roster, and each recipient gets a separately encrypted copy of a message or file.

```sh
npm install @p2party/rooms
```

[Complete API reference](https://github.com/p2party/p2party-js/blob/master/packages/rooms/API.md) · [Source](https://github.com/p2party/p2party-js/tree/master/packages/rooms/src)

## How peers connect

A room has a coordinator elected from its members. A founder starts the first roster. A private link can introduce a guest through stores and, if that takes too long, through its backup signaling door. Words and a PIN go straight to their signaling door. The members authenticate the guest and certify its seat. Signaling helps establish the connection. Room text and file data travel on WebRTC data channels.

A member connects to the coordinator and may open direct links to other members. If a pair cannot connect directly, a member can forward their recipient-encrypted envelopes. A TURN server can carry packets for an eligible WebRTC link. TURN sees network addresses, times and traffic volumes. A forwarding member and a TURN server perform different jobs. The app chooses its invitation route, address-lookup consent and recovery policy. [Connection and relay rules](https://github.com/p2party/p2party-js/blob/master/docs/one-room.md#r1-for-every-member-and-every-link)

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

### Room timings

On an Apple M2 Max in Chromium 159, ten fresh pairs of browser contexts took a median **170.9 ms** from the founder starting the offer to both members being ready. The first short text took **192 ms** to reach the guest. The following **1 MiB file took 92.8 ms**, including a SHA-512 comparison at receipt. These timings use loopback and an in-process invitation carrier. Production introductions also pay for discovery, address lookup and network round trips. [Timings and reproduction steps](https://github.com/p2party/p2party-js/blob/master/docs/benchmarks.md)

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

## Connection status

The SDK reports connection steps and failures as codes. Use `problemOf(error)` to identify a failure and `retryHelps(problem)` to decide whether to offer another attempt. The application supplies the text its users see.

## Across a reload

`GroupReload` snapshots a member's seat and `restore` consumes its claim once. The application chooses a lifetime and where to keep the claim. Treat the claim and key as credentials. The [room API](https://github.com/p2party/p2party-js/blob/master/docs/room-api.md#retry-and-return) covers recovery and rejoining.

## Without a bundler

<details>
<summary>Show the browser import map</summary>

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/rooms": "https://cdn.p2party.com/rooms@0.1.0/rooms.mjs",
      "@p2party/rooms/words": "https://cdn.p2party.com/rooms@0.1.0/words.mjs",
      "@p2party/net": "https://cdn.p2party.com/net@0.1.0/net.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.3/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.3/protocol.mjs",
      "@p2party/session": "https://cdn.p2party.com/session@0.1.0/session.mjs",
      "@p2party/session/internal": "https://cdn.p2party.com/session@0.1.0/internal.mjs"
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
