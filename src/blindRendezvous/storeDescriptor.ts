/**
 * Store identity and routes (Section 4.2).
 *
 * A `StoreId` is stable across compatible descriptor and route rotation, so
 * adding a route or refreshing a lease does not create a different store. What
 * changes with each descriptor is `DescriptorHash` and a monotonic generation.
 *
 * Neither a descriptor nor a route is part of room identity. That separation is
 * the point: a client can add, deny, or replace a store without rekeying a room
 * or reissuing an invitation, and a store learns nothing about the room from
 * either object.
 *
 * The descriptor signature proves possession of the store's identity key, and
 * every route signature is made with that same key — so a route binds the exact
 * `StoreId`, `DescriptorHash`, locator, parameters, family, and lease, and a
 * route cannot be transplanted onto another store or another descriptor.
 */

import { verify } from "../cryptography/ed25519";
import { decodeCanonicalStrict, encodeCanonical } from "./canonicalSchema";
import { concatBytes, domain, sha512Prefix32 } from "./derivations";
import {
  storeDescriptorUnsignedV1Schema,
  storeDescriptorV1Schema,
  storeRouteUnsignedV1Schema,
  storeRouteV1Schema,
} from "./schemas";

import type { LibCrypto } from "../cryptography/libcrypto";

const U64_MAX = 0xffffffffffffffffn;

export interface StoreCheckpointChainStartV1 {
  deliveryProfileHash: Uint8Array;
  chainStartIngressWindow: bigint;
}

export interface StoreDescriptorV1 {
  version: 1;
  storeIdentityEd25519Key: Uint8Array;
  allocationIssuerPublicKeyDer: Uint8Array;
  descriptorGeneration: bigint;
  compatibilityHash: Uint8Array;
  supportedDeliveryProfileHashes: readonly Uint8Array[];
  checkpointChainStarts: readonly StoreCheckpointChainStartV1[];
  /**
   * How many windows back this store serves a finalized window: window `w`
   * through the end of `w + retentionWindows`, as `bucketIsReadable` defines
   * it. Signed, so a signed `out-of-range` for a window inside it is the
   * store withholding, not expiry.
   */
  retentionWindows: number;
  notBeforeUnixMs: bigint;
  notAfterUnixMs: bigint;
  descriptorSignature: Uint8Array;
}

export interface StoreRouteV1 {
  version: 1;
  storeId: Uint8Array;
  descriptorHash: Uint8Array;
  routeFamily: number;
  opaqueLocator: Uint8Array;
  routePublicParameters: Uint8Array;
  notBeforeUnixMs: bigint;
  notAfterUnixMs: bigint;
  routeSignature: Uint8Array;
}

export class StoreDescriptorError extends Error {
  override readonly name = "StoreDescriptorError";

  constructor(message: string) {
    super(`storeDescriptor: ${message}`);
  }
}

const fail: (message: string) => never = (message) => {
  throw new StoreDescriptorError(message);
};

const isUnsignedU64 = (value: unknown): value is bigint =>
  typeof value === "bigint" && value >= 0n && value <= U64_MAX;

const bytesEqual = (left: Uint8Array, right: Uint8Array): boolean => {
  if (left.length !== right.length) return false;
  for (let index = 0; index < left.length; index++)
    if (left[index] !== right[index]) return false;
  return true;
};

const compareBytes = (left: Uint8Array, right: Uint8Array): number => {
  const shared = Math.min(left.length, right.length);
  for (let index = 0; index < shared; index++)
    if (left[index] !== right[index]) return left[index] - right[index];
  return left.length - right.length;
};

/* ------------------------------------------------------------------ *
 * Identifiers
 * ------------------------------------------------------------------ */

/**
 * `StoreId = H("p2party/store-id/v1" || storeIdentityEd25519Key)`
 *
 * Derived from the key alone, which is what makes it survive descriptor and
 * route rotation.
 */
export const storeId = async (
  storeIdentityEd25519Key: Uint8Array,
): Promise<Uint8Array> => {
  if (storeIdentityEd25519Key.length !== 32)
    fail("store identity key must be exactly 32 bytes");
  return sha512Prefix32(
    concatBytes(domain("p2party/store-id/v1"), storeIdentityEd25519Key),
  );
};

/**
 * `DescriptorHash = H("p2party/store-descriptor/v1" ||
 *    Canonical(StoreDescriptorV1 without descriptorSignature))`
 */
export const descriptorHash = async (
  descriptor: StoreDescriptorV1,
): Promise<Uint8Array> => {
  const { descriptorSignature: _signature, ...unsigned } = descriptor;
  return sha512Prefix32(
    concatBytes(
      domain("p2party/store-descriptor/v1"),
      encodeCanonical(storeDescriptorUnsignedV1Schema, unsigned),
    ),
  );
};

/**
 * `RouteId = H("p2party/store-route/v1" ||
 *    Canonical(StoreRouteV1 without routeSignature))`
 */
export const routeId = async (route: StoreRouteV1): Promise<Uint8Array> => {
  const { routeSignature: _signature, ...unsigned } = route;
  return sha512Prefix32(
    concatBytes(
      domain("p2party/store-route/v1"),
      encodeCanonical(storeRouteUnsignedV1Schema, unsigned),
    ),
  );
};

/** `"p2party/store-descriptor-signature/v1" || DescriptorHash` */
export const storeDescriptorSignedMessage = async (
  descriptor: StoreDescriptorV1,
): Promise<Uint8Array> =>
  concatBytes(
    domain("p2party/store-descriptor-signature/v1"),
    await descriptorHash(descriptor),
  );

/** `"p2party/store-route-signature/v1" || RouteId` */
export const storeRouteSignedMessage = async (
  route: StoreRouteV1,
): Promise<Uint8Array> =>
  concatBytes(domain("p2party/store-route-signature/v1"), await routeId(route));

/**
 * `PublicCarrierContextId = H("p2party/public-carrier-context/v1" ||
 *    StoreId || DeliveryProfileHash)`
 *
 * This scopes cryptography and store idempotency: one wrapping, allocation and
 * scheduled-work domain per store and profile, no matter how many routes reach
 * it.
 */
export const publicCarrierContextId = async (
  storeIdBytes: Uint8Array,
  deliveryProfileHash: Uint8Array,
): Promise<Uint8Array> =>
  sha512Prefix32(
    concatBytes(
      domain("p2party/public-carrier-context/v1"),
      storeIdBytes,
      deliveryProfileHash,
    ),
  );

/**
 * `PublicRouteInstanceId = H("p2party/public-route-instance/v1" ||
 *    PublicCarrierContextId || RouteId)`
 *
 * This scopes path health and assurance evidence. Two routes to one store are
 * two instances of one context — never two stores, and never two chances to
 * publish the same object.
 */
export const publicRouteInstanceId = async (
  carrierContextId: Uint8Array,
  routeIdBytes: Uint8Array,
): Promise<Uint8Array> =>
  sha512Prefix32(
    concatBytes(
      domain("p2party/public-route-instance/v1"),
      carrierContextId,
      routeIdBytes,
    ),
  );

/* ------------------------------------------------------------------ *
 * Validation
 * ------------------------------------------------------------------ */

export type StoreValidity =
  { readonly valid: true } | { readonly valid: false; readonly reason: string };

type InvalidStoreValidity = Extract<StoreValidity, { readonly valid: false }>;

const invalid = (reason: string): InvalidStoreValidity => ({
  valid: false,
  reason,
});

type ValidationSnapshot<T> =
  { readonly valid: true; readonly value: T } | InvalidStoreValidity;

const snapshotStoreDescriptor = (
  descriptor: StoreDescriptorV1,
): ValidationSnapshot<StoreDescriptorV1> => {
  try {
    const bytes = encodeCanonical(storeDescriptorV1Schema, descriptor);
    return {
      valid: true,
      value: decodeCanonicalStrict(
        storeDescriptorV1Schema,
        bytes,
      ) as StoreDescriptorV1,
    };
  } catch (error) {
    return invalid(
      error instanceof Error ? error.message : "descriptor is not canonical",
    );
  }
};

const snapshotStoreRoute = (
  route: StoreRouteV1,
): ValidationSnapshot<StoreRouteV1> => {
  try {
    const bytes = encodeCanonical(storeRouteV1Schema, route);
    return {
      valid: true,
      value: decodeCanonicalStrict(storeRouteV1Schema, bytes) as StoreRouteV1,
    };
  } catch (error) {
    return invalid(
      error instanceof Error ? error.message : "route is not canonical",
    );
  }
};

const isSortedUnique = (values: readonly Uint8Array[]): boolean => {
  for (let index = 1; index < values.length; index++)
    if (compareBytes(values[index - 1], values[index]) >= 0) return false;
  return true;
};

/**
 * Validate one private, canonically decoded descriptor snapshot.
 *
 * No caller-owned object reaches an await through this helper.
 */
const storeDescriptorAuthenticOwned = async (
  descriptor: StoreDescriptorV1,
  module?: LibCrypto,
): Promise<StoreValidity> => {
  if (descriptor.version !== 1)
    return invalid("unsupported descriptor version");
  if (descriptor.notAfterUnixMs <= descriptor.notBeforeUnixMs)
    return invalid("descriptor validity interval is empty");

  if (descriptor.supportedDeliveryProfileHashes.length === 0)
    return invalid("descriptor supports no delivery profile");
  if (!isSortedUnique(descriptor.supportedDeliveryProfileHashes))
    return invalid("supported profiles must be sorted and duplicate-free");

  // Exactly one chain start per supported profile, in the same order. A
  // missing entry would leave a profile with no anchor; an extra one would let
  // a store claim a start for a profile it does not serve.
  if (
    descriptor.checkpointChainStarts.length !==
    descriptor.supportedDeliveryProfileHashes.length
  )
    return invalid("every supported profile needs exactly one chain start");
  for (
    let index = 0;
    index < descriptor.checkpointChainStarts.length;
    index++
  ) {
    if (
      !bytesEqual(
        descriptor.checkpointChainStarts[index].deliveryProfileHash,
        descriptor.supportedDeliveryProfileHashes[index],
      )
    )
      return invalid("chain starts must follow the supported-profile order");
  }

  const verified = await verify(
    await storeDescriptorSignedMessage(descriptor),
    descriptor.descriptorSignature,
    descriptor.storeIdentityEd25519Key,
    module,
  );
  if (!verified) return invalid("descriptor signature does not verify");
  return { valid: true };
};

/**
 * `StoreDescriptorAuthentic(descriptor)`.
 *
 * This predicate is deliberately timeless. It proves that the descriptor has
 * one canonical encoding, a non-empty signed lease, a complete profile/chain
 * projection, and a valid store-identity signature. Historical verification
 * and core reduction must not make this answer depend on the wall clock.
 */
export const storeDescriptorAuthentic = async (
  descriptor: StoreDescriptorV1,
  module?: LibCrypto,
): Promise<StoreValidity> => {
  const snapshot = snapshotStoreDescriptor(descriptor);
  if (!snapshot.valid) return snapshot;
  return storeDescriptorAuthenticOwned(snapshot.value, module);
};

/**
 * `StoreDescriptorActiveAt(descriptor, atUnixMs)`.
 *
 * Network adapters use an explicit transaction instant. The cheap half-open
 * lease check precedes signature verification.
 */
export const storeDescriptorActiveAt = async (
  descriptor: StoreDescriptorV1,
  atUnixMs: bigint,
  module?: LibCrypto,
): Promise<StoreValidity> => {
  const snapshot = snapshotStoreDescriptor(descriptor);
  if (!snapshot.valid) return snapshot;

  if (!isUnsignedU64(atUnixMs))
    return invalid("activation instant must be an unsigned 64-bit integer");
  if (
    atUnixMs < snapshot.value.notBeforeUnixMs ||
    atUnixMs >= snapshot.value.notAfterUnixMs
  )
    return invalid("descriptor is not valid at this instant");
  return storeDescriptorAuthenticOwned(snapshot.value, module);
};

const storeRouteSemanticallyValidOwned = (
  route: StoreRouteV1,
): StoreValidity => {
  if (route.version !== 1) return invalid("unsupported route version");
  if (route.notAfterUnixMs <= route.notBeforeUnixMs)
    return invalid("route lease is empty");
  return { valid: true };
};

interface StoreRouteValidationSnapshot {
  readonly valid: true;
  readonly route: StoreRouteV1;
  readonly descriptor: StoreDescriptorV1;
}

/**
 * Snapshot the smaller, attacker-controlled route before even reading the
 * descriptor. Its canonical and cheap semantic checks reject bad work before
 * descriptor hashing or signature verification can begin.
 */
const snapshotStoreRouteValidation = (
  route: StoreRouteV1,
  descriptor: StoreDescriptorV1,
): StoreRouteValidationSnapshot | InvalidStoreValidity => {
  const routeSnapshot = snapshotStoreRoute(route);
  if (!routeSnapshot.valid) return routeSnapshot;

  const routeSemantic = storeRouteSemanticallyValidOwned(routeSnapshot.value);
  if (!routeSemantic.valid) return routeSemantic;

  const descriptorSnapshot = snapshotStoreDescriptor(descriptor);
  if (!descriptorSnapshot.valid)
    return invalid(`descriptor: ${descriptorSnapshot.reason}`);

  return {
    valid: true,
    route: routeSnapshot.value,
    descriptor: descriptorSnapshot.value,
  };
};

/**
 * Authenticate private, canonically decoded validation snapshots.
 *
 * The route has already passed its cheap semantic checks before this helper is
 * entered, so descriptor signature work cannot be induced by a malformed
 * route.
 */
const storeRouteAuthenticOwned = async (
  route: StoreRouteV1,
  descriptor: StoreDescriptorV1,
  module?: LibCrypto,
): Promise<StoreValidity> => {
  const descriptorAuthentic = await storeDescriptorAuthenticOwned(
    descriptor,
    module,
  );
  if (!descriptorAuthentic.valid)
    return invalid(`descriptor: ${descriptorAuthentic.reason}`);

  if (
    !bytesEqual(
      route.storeId,
      await storeId(descriptor.storeIdentityEd25519Key),
    )
  )
    return invalid("route names a different store");
  if (!bytesEqual(route.descriptorHash, await descriptorHash(descriptor)))
    return invalid("route names a different descriptor");

  const verified = await verify(
    await storeRouteSignedMessage(route),
    route.routeSignature,
    descriptor.storeIdentityEd25519Key,
    module,
  );
  if (!verified) return invalid("route signature does not verify");
  return { valid: true };
};

/**
 * `StoreRouteAuthentic(route, descriptor)`.
 *
 * Descriptor authenticity is part of this predicate. The route signature is
 * made with that descriptor's store identity key, so a route lifted from
 * another store or descriptor generation cannot become an authorized path.
 */
export const storeRouteAuthentic = async (
  route: StoreRouteV1,
  descriptor: StoreDescriptorV1,
  module?: LibCrypto,
): Promise<StoreValidity> => {
  const snapshot = snapshotStoreRouteValidation(route, descriptor);
  if (!snapshot.valid) return snapshot;
  return storeRouteAuthenticOwned(snapshot.route, snapshot.descriptor, module);
};

/**
 * `StoreRouteActiveAt(route, descriptor, atUnixMs)`.
 *
 * This checks the route's own half-open lease before timeless route and
 * descriptor authenticity. Callers that also require the descriptor itself to
 * be active at the same instant must check `storeDescriptorActiveAt` as the
 * specification requires for that operation.
 */
export const storeRouteActiveAt = async (
  route: StoreRouteV1,
  descriptor: StoreDescriptorV1,
  atUnixMs: bigint,
  module?: LibCrypto,
): Promise<StoreValidity> => {
  const snapshot = snapshotStoreRouteValidation(route, descriptor);
  if (!snapshot.valid) return snapshot;

  if (!isUnsignedU64(atUnixMs))
    return invalid("activation instant must be an unsigned 64-bit integer");
  if (
    atUnixMs < snapshot.route.notBeforeUnixMs ||
    atUnixMs >= snapshot.route.notAfterUnixMs
  )
    return invalid("route lease does not cover this instant");
  return storeRouteAuthenticOwned(snapshot.route, snapshot.descriptor, module);
};

/**
 * Compatibility wrapper for callers that validate descriptor activation.
 *
 * New timeless protocol checks should call `storeDescriptorAuthentic`
 * directly.
 */
export const validateStoreDescriptor = storeDescriptorActiveAt;

/**
 * Compatibility wrapper for callers that validate route activation.
 *
 * New timeless protocol checks should call `storeRouteAuthentic` directly.
 */
export const validateStoreRoute = storeRouteActiveAt;

/** Whether a descriptor serves a given delivery profile. */
export const descriptorSupportsProfile = (
  descriptor: StoreDescriptorV1,
  deliveryProfileHash: Uint8Array,
): boolean =>
  descriptor.supportedDeliveryProfileHashes.some((hash) =>
    bytesEqual(hash, deliveryProfileHash),
  );

/** The immutable chain start this store declares for a profile, if any. */
export const descriptorChainStart = (
  descriptor: StoreDescriptorV1,
  deliveryProfileHash: Uint8Array,
): bigint | null => {
  const entry = descriptor.checkpointChainStarts.find((start) =>
    bytesEqual(start.deliveryProfileHash, deliveryProfileHash),
  );
  return entry?.chainStartIngressWindow ?? null;
};

/**
 * Two valid descriptors deriving one `StoreId` that name different chain
 * starts for one profile.
 *
 * This is signed equivocation about where the accountability chain begins, and
 * the specification makes it permanent for that store and profile: a higher
 * descriptor generation cannot clear it, because a clean reset requires a new
 * store identity. Canonical order is by descriptor hash, so one fault yields
 * one proof.
 */
export const chainStartConflict = async (
  first: StoreDescriptorV1,
  second: StoreDescriptorV1,
  deliveryProfileHash: Uint8Array,
  module?: LibCrypto,
): Promise<
  | { readonly conflicting: false }
  | {
      readonly conflicting: true;
      readonly canonicalOrder: readonly [StoreDescriptorV1, StoreDescriptorV1];
    }
> => {
  /*
   * Own all caller-controlled bytes before the first asynchronous hash or
   * signature operation. A conflict is permanent evidence, so returning a
   * caller-mutated descriptor or accepting an unsigned shape would be unsafe.
   */
  const firstSnapshot = snapshotStoreDescriptor(first);
  const secondSnapshot = snapshotStoreDescriptor(second);
  if (!firstSnapshot.valid || !secondSnapshot.valid)
    return { conflicting: false };
  if (
    !(deliveryProfileHash instanceof Uint8Array) ||
    deliveryProfileHash.length !== 32
  )
    return { conflicting: false };
  const privateFirst = firstSnapshot.value;
  const privateSecond = secondSnapshot.value;
  const privateDeliveryProfileHash = Uint8Array.from(deliveryProfileHash);

  const [firstStore, secondStore] = await Promise.all([
    storeId(privateFirst.storeIdentityEd25519Key),
    storeId(privateSecond.storeIdentityEd25519Key),
  ]);
  if (!bytesEqual(firstStore, secondStore)) return { conflicting: false };

  if (
    !descriptorSupportsProfile(privateFirst, privateDeliveryProfileHash) ||
    !descriptorSupportsProfile(privateSecond, privateDeliveryProfileHash)
  )
    return { conflicting: false };

  const firstStart = descriptorChainStart(
    privateFirst,
    privateDeliveryProfileHash,
  );
  const secondStart = descriptorChainStart(
    privateSecond,
    privateDeliveryProfileHash,
  );
  if (firstStart === null || secondStart === null || firstStart === secondStart)
    return { conflicting: false };

  const [firstAuthentic, secondAuthentic] = await Promise.all([
    storeDescriptorAuthenticOwned(privateFirst, module),
    storeDescriptorAuthenticOwned(privateSecond, module),
  ]);
  if (!firstAuthentic.valid || !secondAuthentic.valid)
    return { conflicting: false };

  const [firstHash, secondHash] = await Promise.all([
    descriptorHash(privateFirst),
    descriptorHash(privateSecond),
  ]);
  return {
    conflicting: true,
    canonicalOrder:
      compareBytes(firstHash, secondHash) < 0
        ? [privateFirst, privateSecond]
        : [privateSecond, privateFirst],
  };
};
