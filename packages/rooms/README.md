# @p2party/rooms

Member-hosted WebRTC rooms. People join by invitation link or by room words and a PIN. The members keep the roster, and each recipient gets a separately encrypted copy of a message or file.

```sh
npm install @p2party/rooms
```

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
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.2/crypto.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.2/protocol.mjs",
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
