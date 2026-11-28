import type { ReceiveActivity } from "./outboxTypes";

/**
 * Who a receive belongs to: the fields its activity row carries for the whole
 * life of the row. The sender's key is what MAX_INCOMPLETE_RECEIVES_PER_SENDER
 * counts by, so a row that lost it would stop counting.
 */
export interface ReceiveIdentity {
  merkleRoot: string;
  roomId: string;
  fromPeerId: string;
  fromPeerPublicKey?: string;
}

type ActivityState = Omit<ReceiveActivity, keyof ReceiveIdentity>;

/**
 * The one way a receive's activity row is built: its identity, copied from
 * the chunk, message row or earlier activity row it comes from, then its
 * state. Every writer goes through this or `updatedActivityRow`, so none can
 * drop the room or the sender's key.
 */
export const receiveActivityRow = (
  identity: ReceiveIdentity,
  state: ActivityState,
): ReceiveActivity => ({
  ...state,
  merkleRoot: identity.merkleRoot,
  roomId: identity.roomId,
  fromPeerId: identity.fromPeerId,
  ...(identity.fromPeerPublicKey === undefined
    ? {}
    : { fromPeerPublicKey: identity.fromPeerPublicKey }),
});

/** An existing row with some of its state changed and its identity kept. */
export const updatedActivityRow = (
  row: ReceiveActivity,
  changes: Partial<ActivityState>,
): ReceiveActivity => {
  const {
    merkleRoot: _merkleRoot,
    roomId: _roomId,
    fromPeerId: _fromPeerId,
    fromPeerPublicKey: _fromPeerPublicKey,
    ...state
  } = row;
  void _merkleRoot;
  void _roomId;
  void _fromPeerId;
  void _fromPeerPublicKey;
  return receiveActivityRow(row, { ...state, ...changes });
};
