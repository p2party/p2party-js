/**
 * @p2party/protocol: what the wire and the operators' descriptors are,
 * without I/O. The wire constants let a caller build its own outer framing:
 * a session hands back opaque fixed-size frames and expects the same back, so
 * an adapter length-checks and version-checks records itself, with these
 * values rather than copies that a wire break would silently invalidate.
 */
export * from "./wire";
export * from "./metadata";
export * from "./messageTypes";
export * from "./serverDescriptor";
export * from "./ip";
export * from "./base64url";
export { VERSION } from "./version";
