import { observeIceConnection, type IceObservation } from "./iceObservation";

type RoomStage = "admitted" | "peer-found" | "session-ready" | "first-ack";
export interface RelayObservation {
  stage:
    | "relay-requested"
    | "relay-granted"
    | "relay-refused"
    | "relay-failed"
    | "path-upgraded";
  detail: { peerId: string; reason?: string };
}
export type RoomConnectionObservation =
  IceObservation | { stage: RoomStage } | RelayObservation;
type Observer = {
  observe: (event: RoomConnectionObservation) => void;
  signal: AbortSignal;
  seen: Set<RoomStage>;
};
type RoomObservers = { listeners: Set<Observer>; id?: string };
const rooms = new Map<string, RoomObservers>();
const byId = new Map<string, RoomObservers>();

/** Register before joining. Only this room's events are reported. Aborting
 * releases its subscriber and all listeners on peer connections. */
export function observeRoomConnection(
  roomUrl: string,
  observe: Observer["observe"],
  signal: AbortSignal,
) {
  if (signal.aborted) return;
  const room = rooms.get(roomUrl) ?? { listeners: new Set<Observer>() };
  const subscriber = { observe, signal, seen: new Set<RoomStage>() };
  room.listeners.add(subscriber);
  rooms.set(roomUrl, room);
  signal.addEventListener(
    "abort",
    () => {
      room.listeners.delete(subscriber);
      if (!room.listeners.size) {
        rooms.delete(roomUrl);
        if (room.id && byId.get(room.id) === room) byId.delete(room.id);
      }
    },
    { once: true },
  );
}

export function observeRoomAdmission(roomUrl: string, roomId: string) {
  const room = rooms.get(roomUrl);
  if (!room) return;
  if (room.id && room.id !== roomId && byId.get(room.id) === room)
    byId.delete(room.id);
  room.id = roomId;
  byId.set(roomId, room);
  reportRoomStage(roomId, "admitted");
}

export function reportRoomStage(roomId: string, stage: RoomStage) {
  byId.get(roomId)?.listeners.forEach((subscriber) => {
    if (subscriber.seen.has(stage)) return;
    subscriber.seen.add(stage);
    try {
      subscriber.observe({ stage });
    } catch {
      /* Optional reporting. */
    }
  });
}

export function reportRelayStage(roomId: string, event: RelayObservation) {
  byId.get(roomId)?.listeners.forEach(({ observe }) => {
    try {
      observe(event);
    } catch {
      /* Optional reporting. */
    }
  });
}

export function observeNewRoomEdge(
  roomUrl: string,
  roomId: string,
  pc: RTCPeerConnection,
) {
  const room = rooms.get(roomUrl);
  if (!room) return;
  // A subscriber may join an already admitted named room.
  observeRoomAdmission(roomUrl, roomId);
  reportRoomStage(roomId, "peer-found");
  room.listeners.forEach(({ observe, signal }) =>
    observeIceConnection(pc, observe, signal),
  );
}
