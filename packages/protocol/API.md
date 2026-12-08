# @p2party/protocol API

[Package guide](README.md)

Each entry below is an import path. Select a name for its typed declaration and implementation. Optional arguments have a question mark.

## `@p2party/protocol`

### Functions

- [`assertMetadataV1(metadata: Metadata)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/metadata.ts#L24) → `void`
  Validate the authenticated metadata profile before any offsets are used or storage is allocated. All numeric wire fields are uint64s; converting a value above 2^53-1 to Number loses precision, so those values fail closed.
- [`canonicalDirectoryJSON(value: unknown)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/serverDescriptor.ts#L169) → `string`
- [`canonicalIp(value: string)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/ip.ts#L7) → `string | undefined`
  An IP address in one form, or undefined for anything else (a host name, an mDNS name, a zone): IPv4 dotted decimal; IPv6 as the URL standard serializes it (lowercase, compressed); an IPv4-mapped IPv6 address as its IPv4 address.
- [`deserializeMetadata(buffer: Uint8Array<ArrayBufferLike>)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/metadata.ts#L87) → `Metadata`
- [`fromBase64Url(value: string)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/base64url.ts#L15) → `Uint8Array<ArrayBuffer>`
  Read a base64url byte field. The platform decodes; the field must be the canonical spelling of what it decoded: no padding, no whitespace and no stray bits, which `Uint8Array.fromBase64` alone would accept. Anything else throws a `SyntaxError`.
- [`getMessageType(data: string | File)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/messageTypes.ts#L197) → `number`
- [`getMimeType(messageType: number)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/messageTypes.ts#L269) → `MimeType`
- [`httpsOrigin(s: unknown)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/serverDescriptor.ts#L44) → `boolean`
- [`isRatchetRootSuite(value: unknown)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L138) → `boolean`
- [`readServerDescriptor(value: unknown, origin: string, now?: number, fallbackVerifier?: DescriptorVerifier | undefined)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/serverDescriptor.ts#L208) → `Promise<ServerDescriptor | undefined>`
  The HTTPS origin requested by the caller is part of the signed body.
- [`relayAddresses(value: unknown)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/serverDescriptor.ts#L103) → `boolean`
  One to four distinct IP addresses, each in the one text `canonicalIp` gives it: IPv4 in dotted decimal; IPv6 in lower case, compressed as RFC 5952 says and as a URL writes a host, without brackets. A zone index, an IPv4-mapped IPv6 address (its IPv4 form is the address), any other spelling of an address, and a host name are refused. p2party-server publishes the relay role's `addresses` by the same rules.
- [`serializeMetadata(metadata: Metadata)`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/metadata.ts#L66) → `Uint8Array<ArrayBufferLike>`

### Values

- [`BASE64URL`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/base64url.ts#L7)
  Byte fields on the wire are base64url without padding (RFC 4648 section 5), as `Uint8Array.prototype.toBase64(BASE64URL)` writes them. The platform encodes and decodes; a field is read only in its one canonical spelling.
- [`CHUNK_AAD_HEADER_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L92)
- [`CHUNK_HEADER_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L103)
- [`CHUNK_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L34)
- [`CHUNK_PLAINTEXT_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L33)
- [`CHUNK_RATCHET_HEADER_END`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L101)
- [`CHUNK_SIZE_FLOOR`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L38)
- [`CHUNK_START`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L26)
- [`DECRYPTED_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L39)
- [`DOOR_PROTOCOL_VERSION`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L49)
  The one signaling protocol p2party-server speaks and its descriptor names: the door's (doorSignaling.ts of
- [`FRAME_TYPE_CHUNK`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L53)
- [`FRAME_TYPE_COVER`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L58)
- [`FRAME_TYPE_HANDSHAKE`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L52)
- [`FRAME_TYPE_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L51)
- [`FRAME_TYPE_PQ_CONTROL`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L59)
- [`FRAME_TYPE_PREKEY_CHUNK`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L66)
- [`FRAME_TYPE_RECEIPT`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L54)
- [`MAX_DIRECTORY_PEERS`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/serverDescriptor.ts#L11)
  The most origins a directory names, and the most peers a descriptor suggests.
- [`MAX_MESSAGE_SIZE`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L10)
- [`MESSAGE_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L6)
- [`MESSAGE_START`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L111)
- [`METADATA_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L13)
- [`MessageType`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/messageTypes.ts#L2)
- [`NAMED_PREKEY_START_BYTES`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L70)
- [`NAME_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L12)
- [`PQ_EPOCH_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L88)
- [`PQ_TAG`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L75)
- [`PQ_TAG_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L74)
- [`PROOF_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L23)
- [`PROTOCOL_VERSION`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L46)
- [`RATCHET_DHPUB_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L85)
- [`RATCHET_NONCE_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L89)
- [`RATCHET_N_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L86)
- [`RATCHET_PN_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L87)
- [`RATCHET_ROOT_SUITE`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L136)
  Backward source alias for the 0.10 default suite.
- [`RATCHET_ROOT_SUITES`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L128)
- [`RATCHET_ROOT_SUITE_MLKEM1024`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L126)
- [`RATCHET_ROOT_SUITE_MLKEM512`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L122)
- [`RATCHET_ROOT_SUITE_MLKEM768`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L124)
- [`RELAY_GRANT_PATH`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L50)
- [`VERSION`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/version.ts#L4)
  This package's version, as its package.json gives it.
- [`WIRE_AEAD_TAG_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L4)
- [`WIRE_CHUNK_FRAME_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L114)
- [`WIRE_HASH_LEN`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L3)

### Types

- [`BasicMetadata`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/metadata.ts#L4)
- [`DescriptorVerifier`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/serverDescriptor.ts#L202)
- [`DirectoryRoles`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/serverDescriptor.ts#L13)
- [`FileExtension`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/messageTypes.ts#L195)
- [`KnownFileExtension`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/messageTypes.ts#L131)
- [`KnownMimeType`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/messageTypes.ts#L69)
- [`Metadata`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/metadata.ts#L15)
- [`MimeType`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/messageTypes.ts#L129)
- [`RatchetRootSuite`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/wire.ts#L133)
- [`ServerDescriptor`](https://github.com/p2party/p2party-js/blob/protocol-v0.1.5/packages/protocol/src/serverDescriptor.ts#L42)
