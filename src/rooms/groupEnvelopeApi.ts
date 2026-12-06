/**
 * Per-recipient envelopes for peer-hosted groups: the interface the group
 * transport uses, without the implementation.
 *
 * The group transport receives the implementation through
 * `DynamicGroupOptions.envelopes`; production code loads it on first use with
 * {@link sdkGroupEnvelopes}. Tests inject a stand-in with the same interface.
 */
export type {
  GroupContentKey,
  GroupEnvelopes,
  GroupEnvelopeScope,
} from "./groupEnvelopes";
import type { GroupEnvelopes, GroupEnvelopeScope } from "./groupEnvelopes";

export const GROUP_ENVELOPE_SUITE = "x25519-mlkem1024-hqc5-v510-envelope-v1";

/** The capsule names a prekey this browser no longer holds. */
export type GroupEnvelopeUnknownKeyClass = abstract new (
  ...args: never[]
) => Error;

/** The part of the envelope module that the group transport uses. */
export type GroupEnvelopeModule = {
  readonly GROUP_ENVELOPE_SUITE: typeof GROUP_ENVELOPE_SUITE;
  readonly GroupEnvelopeUnknownKey: GroupEnvelopeUnknownKeyClass;
  /** With `wasmBinary`, the SDK builds its module from those bytes and hands
   * them to its HQC worker without fetching anything. */
  createGroupEnvelopes(
    scope: GroupEnvelopeScope,
    options?: { wasmBinary?: ArrayBuffer | Uint8Array },
  ): Promise<GroupEnvelopes>;
};

/** Sizes fixed by the suite's wire format. They bound frame budgets. */
export const GROUP_ENVELOPE_CAPSULE_BYTES = 8 + 32 + 1568 + 14421 + 12 + 48;
export const GROUP_ENVELOPE_ADVERT_ENTRY_BYTES = 8 + 32 + 1568 + 7237;
export const GROUP_ENVELOPE_MAX_STOCK = 7;

/** Load the envelope implementation on first use. */
export const sdkGroupEnvelopes = (): Promise<GroupEnvelopeModule> =>
  import("./groupEnvelopes");
