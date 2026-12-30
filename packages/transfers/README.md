# @p2party/transfers

This research package lets a sender close their browser after two partial storage operators sign for their pieces. A complete pickup link works for anyone who receives it. A separate invitation lets a browser volunteer encrypted pieces.

## Try the transfer

Check out the `research/partial-storage-demo` branch in both the [website](https://github.com/p2party/p2party.com/tree/research/partial-storage-demo) and the [operator](https://github.com/p2party/p2party-server/tree/research/partial-storage-demo) repositories, in sibling directories named `p2party.com` and `p2party-server`. Run `bun install --frozen-lockfile` and `bun run db:generate` in the operator checkout. In the website checkout, run `npm ci` and `npm run demo:transfer`. Open the printed local URL. The launcher writes the two upload capabilities to a private temporary file and prints its path. Select a file, enter the expected audience and the two capabilities, then create the transfer. Give the helper link to a second browser and the pickup link to a third. The sender can go offline as soon as both signed receipts verify. Ctrl-C stops the local services and clears their test directories.

For an automated interruption and independent SHA-512 comparison of the exported file, run `bun --no-env-file e2e/transfer-swarm.mjs 10000000000 /tmp/transfer-result.json` in the same site checkout. This exercise needs enough disk space for the input, two operator databases, the recipient's resumable copy and export, plus temporary browser files.

## Package interfaces

- `upload` accepts a file, two operator origins with pinned signing keys and upload capabilities, a retention term, and sender preferences. It streams padded, authenticated ciphertext to the operators and checks each receipt. The sender's expected audience determines how much volunteer caching can help. The link can be forwarded until expiry.
- `fragment` and `readFragment` encode and decode the two kinds of invitation. The pickup fragment carries the file decryption key. Share the complete fragment only with readers. Keep filenames, fragments, seats and capabilities out of server and analytics logs.
- `pickup` verifies the signed manifest and both custody receipts, checks each piece before using it, and authenticates previously saved stripes when resuming. `browserSink` implements the sink in origin-private storage. Call `copyTo` to stream the verified output into a writable file.
- `cachePieces` applies a browser volunteer's disk, upload, download and concurrency limits. `swarmIntroductions` exchanges encrypted WebRTC descriptions through a ticketed mailbox. Peers advertise availability over their data channel. Active browser helpers use the same `VolunteerLink` as room relays.
- `@p2party/transfers/routing` provides blind introduction tickets, pinned Oblivious HTTP routes and opt-in idle cover. Supply private transport to upload and pickup when the source address must be separated from the storage request. Direct WebRTC reveals the connecting peers' addresses. A TURN-only route reveals the connection endpoints to its relay.
- `@p2party/transfers/wire` defines the operator policy, canonical encodings, placement and receipt fields shared by the website, storage role and validators of a receipt. The SDK calls the existing crypto, protocol and network packages for encryption, signatures, hashes, Merkle verification, encoding and bounded I/O.

The demo uses the published SDK packages. To verify the website lockfile against the release checksums, run `npm run provenance:check` in the website checkout.

## Browser import map

A browser page can load the released modules with this import map.

```html
<script type="importmap">
  {
    "imports": {
      "@p2party/transfers": "https://cdn.p2party.com/transfers@0.1.3/transfers.mjs",
      "@p2party/crypto": "https://cdn.p2party.com/crypto@0.1.5/crypto.mjs",
      "@p2party/net": "https://cdn.p2party.com/net@0.1.2/net.mjs",
      "@p2party/protocol": "https://cdn.p2party.com/protocol@0.1.5/protocol.mjs",
      "@p2party/rooms": "https://cdn.p2party.com/rooms@0.1.10/rooms.mjs",
      "@p2party/session": "https://cdn.p2party.com/session@0.1.2/session.mjs",
      "@p2party/session/internal": "https://cdn.p2party.com/session@0.1.2/internal.mjs",
      "@p2party/transfers/wire": "https://cdn.p2party.com/transfers@0.1.3/wire.mjs",
      "@p2party/transfers/routing": "https://cdn.p2party.com/transfers@0.1.3/routing.mjs"
    }
  }
</script>
<script type="module">
  import { readFragment } from "@p2party/transfers/wire";
  if (location.hash) readFragment(location.hash);
</script>
```
