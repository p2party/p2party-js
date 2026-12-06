/** The protocol layer's public API: what the wire and the operators'
 * descriptors are, without I/O. */
/**
 * The wire constants a caller needs to build its own outer framing. The
 * session hands back opaque fixed-size frames and expects the same back, so an
 * adapter has to length-check and version-check records itself; exporting
 * these keeps it from hardcoding values that a wire break would silently
 * invalidate.
 */
export {
  DOOR_PROTOCOL_VERSION,
  PROTOCOL_VERSION,
  WIRE_CHUNK_FRAME_LEN,
} from "./wire";
export { canonicalIp } from "./ip";
export {
  readServerDescriptor,
  relayAddresses,
  type DirectoryRoles,
  type ServerDescriptor,
} from "./serverDescriptor";
