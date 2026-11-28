import { hasTerminalPeerHandshakeFailure } from "./handshakeFailure";
import { debugLog } from "../utils/debug";
import { isUUID, isHexadecimal } from "../utils/formatValidation";

import { handleChallenge } from "./handleChallenge";
import { establishSignaledConnection } from "./connectionSignal";
import {
  isRoomMember,
  mergePeerRosterDelta,
  parsePeerLeft,
  parsePeerRosterSnapshot,
  planPeerDeparture,
} from "./peerRosterDelta";
import {
  commitRoomResponsePlan,
  isExactExpiredTurnGeneration,
  parseRoomResponseCorrelation,
  planRoomResponse,
} from "./roomResponse";
import { requestRoomFromSignaling } from "./requestRoom";

import webrtcApi, { snapshotPeerConnections } from "../api/webrtc";
import {
  frameNamesAnotherAuthenticatedKey,
  refusesPeerKeyChange,
} from "../api/webrtc/peerKeyBinding";
import { clearRetiredPeerSocketGenerations } from "../api/webrtc/peerSocketGeneration";
import {
  getRoomIceConfigurationMutex,
  releaseRoomIceConfigurationMutex,
  runRoomResponseCommitExclusive,
} from "../api/webrtc/negotiationLock";
import signalingServerApi, {
  sendRoomRequestMessage,
} from "../api/signalingServerApi";

import {
  setPeer,
  setKnownRoomPeers,
  setChannel,
  setConnectingToPeers,
  expireRoomTurnCredentials,
  rollbackRoomResponse,
  notePeerPresence,
  peerDeparted,
} from "../reducers/roomSlice";
import { setChallengeId, setPeerData } from "../reducers/keyPairSlice";

import type { BaseQueryApi } from "@reduxjs/toolkit/query";
import type { State } from "../store";
import type { AcceptedRoomResponsePlan } from "./roomResponse";
import type {
  WebSocketMessageChallengeRequest,
  WebSocketMessageChallengeResponse,
  WebSocketMessageRoomIdResponse,
  WebSocketMessageDescriptionReceive,
  WebSocketMessageCandidateReceive,
  WebSocketMessagePeersResponse,
  WebSocketMessageConnectionRequest,
  WebSocketMessageSuccessfulChallenge,
  WebSocketMessageError,
  WebSocketMessagePingRequest,
  WebSocketMessagePeerConnectionResponse,
  WebSocketMessagePeerLeft,
  WebSocketMessageRoomLeftResponse,
} from "../utils/interfaces";
import type { IRTCPeerConnection } from "../api/webrtc/interfaces";
import { getDBAddressBookEntry, getDBPeerIsBlacklisted } from "../db/api";
import { isCanonicalEd25519Identity } from "../utils/identityRole";
import { isProtocolVersionCompatible } from "../utils/protocolVersion";
import {
  isFreshSignalingChallenge,
  isSignalingChallengeSuccess,
} from "../utils/signalingAuth";
import { findActiveSignalingRoomIndex } from "../utils/signalingRoomLifecycle";
import { signalingPeerRequestDebouncer } from "../utils/signalingPeerRequestDebouncer";
import { SIGNALING_PROTOCOL_VERSION } from "../utils/constants";
import {
  areCanonicalConnectionLabels,
  isBoundedDescription,
  isBoundedIceCandidate,
  MAX_SIGNALING_MESSAGE_CHARS,
} from "../utils/signalingBounds";
import {
  claimRoomResponse,
  clearRoomCredentialRefreshIfOwned,
  completeRoomResponse,
  finalizeRoomCredentialRefresh,
  isRoomCredentialRefreshReservationCurrent,
  isRoomResponseClaimCurrent,
  rejectRoomResponse,
  reserveRoomCredentialRefresh,
} from "../utils/roomRequestCoordinator";
import { classifySignalingHeartbeat } from "../utils/signalingIngressQueue";
import { acknowledgeRoomLeft } from "../utils/roomLeaveCoordinator";

/**
 * An edge that has a working transport, or one ICE is still trying to keep:
 * "disconnected" heals by ICE restart or is torn down by its own grace timer.
 * A `peerLeft` report never closes one of these.
 */
const isConnectedEdge = (connection: IRTCPeerConnection): boolean =>
  connection.connectionState === "connected" ||
  connection.connectionState === "disconnected";

const pendingProofs = new WeakMap<
  WebSocket,
  WebSocketMessageChallengeResponse
>();

const handleWebSocketMessage = async (
  event: MessageEvent,
  ws: WebSocket,
  api: BaseQueryApi,
  isCurrentSocket: () => boolean = () => true,
  // Reports each answered server heartbeat to the socket's liveness watchdog.
  // Passed in by the socket owner rather than imported, so this handler stays
  // free of any dependency on the live socket's state.
  onHeartbeat: () => void = () => undefined,
  onVersionMismatch: () => void = () =>
    ws.close(4003, "Unsupported signaling protocol version"),
) => {
  try {
    if (!isCurrentSocket()) return;
    if (event.data === "PING") {
      if (!isCurrentSocket()) return;
      ws.send("PONG");
      onHeartbeat();

      return;
    }

    const serialized = String(event.data);
    if (serialized.length > MAX_SIGNALING_MESSAGE_CHARS) {
      console.error("Rejecting oversized signaling message");
      return;
    }
    const message = JSON.parse(serialized) as
      | WebSocketMessagePingRequest
      | WebSocketMessageChallengeRequest
      | WebSocketMessageRoomIdResponse
      | WebSocketMessageDescriptionReceive
      | WebSocketMessageCandidateReceive
      | WebSocketMessagePeersResponse
      | WebSocketMessageConnectionRequest
      | WebSocketMessageSuccessfulChallenge
      | WebSocketMessageError
      | WebSocketMessagePeerConnectionResponse
      | WebSocketMessagePeerLeft
      | WebSocketMessageRoomLeftResponse;

    if (
      (message.type === "authChallenge" || message.type === "challenge") &&
      typeof message.protocolVersion === "number" &&
      !isProtocolVersionCompatible(message.protocolVersion)
    ) {
      onVersionMismatch();
      return;
    }

    // The choke point for keys the server names (peerKeyBinding): a frame of
    // any type that names another key for a peer whose edge has authenticated
    // is dropped here, before anything below records, connects or tears down.
    if (
      frameNamesAnotherAuthenticatedKey(
        api.dispatch,
        snapshotPeerConnections(),
        message,
      )
    )
      return;

    switch (message.type) {
      case "ping": {
        if (classifySignalingHeartbeat(event.data) !== "json") {
          console.error("Rejecting malformed signaling heartbeat");
          break;
        }
        const { keyPair } = api.getState() as State;

        await api.dispatch(
          signalingServerApi.endpoints.sendMessage.initiate(
            {
              content: {
                type: "pong",
                fromPeerId: keyPair.peerId,
              },
            },
            { track: false },
          ),
        );
        onHeartbeat();

        break;
      }

      case "roomLeft": {
        if (!acknowledgeRoomLeft(message, ws))
          console.error(
            "Rejecting unsolicited, stale, or malformed room leave acknowledgement",
          );
        break;
      }

      case "authChallenge": {
        if (!isFreshSignalingChallenge(message)) {
          console.error("Rejecting malformed or incompatible auth challenge");
          ws.close(4002, "Malformed signaling authentication frame");
          break;
        }
        const { keyPair } = api.getState() as State;

        const challengeResponse = await handleChallenge(
          keyPair,
          ws.url,
          message.challenge,
        );
        if (!isCurrentSocket()) break;
        pendingProofs.set(ws, challengeResponse);
        ws.send(JSON.stringify(challengeResponse));

        break;
      }

      case "roomId": {
        // A relay is what lets two peers behind symmetric or carrier-grade NAT
        // reach each other at all; without one the edge simply fails to
        // connect, or flaps as soon as its direct path stops working.
        //
        // The signaling server chooses the relay, and a relay only ever sees
        // DTLS-encrypted frames, so this is not a new disclosure. What is
        // still refused is anything that is not a relay URI: an arbitrary
        // string here would be handed straight to the browser's ICE stack.
        const correlation = parseRoomResponseCorrelation(message);
        if (!correlation) {
          console.error("Rejecting malformed room response correlation");
          break;
        }
        const claim = claimRoomResponse(
          correlation.roomLocator,
          correlation.roomRequestId,
        );
        if (!claim) {
          console.error("Rejecting unsolicited or stale room response");
          break;
        }

        const { rooms, signalingServer } = api.getState() as State;
        const initialPlan = planRoomResponse(
          message,
          rooms,
          claim,
          signalingServer.serverUrl,
        );
        if (!initialPlan.accepted) {
          rejectRoomResponse(
            claim.roomUrl,
            claim.roomRequestId,
            new Error(`roomRequest: ${initialPlan.reason}`),
          );
          console.error(
            initialPlan.reason === "malformed-turn-credentials"
              ? "Rejecting malformed TURN credentials"
              : "Rejecting incompatible or malformed room response",
          );
          break;
        }
        let plan: AcceptedRoomResponsePlan = initialPlan;

        let refreshReservation;
        try {
          refreshReservation = reserveRoomCredentialRefresh(
            plan.roomUrl,
            plan.expiresAtUnixSeconds,
          );
        } catch (error) {
          rejectRoomResponse(
            plan.roomUrl,
            plan.roomRequestId,
            error instanceof Error
              ? error
              : new Error("roomRequest: TURN refresh capacity is exhausted"),
          );
          break;
        }

        try {
          const hasCurrentRoomResponseLease = (): boolean =>
            isCurrentSocket() &&
            isRoomResponseClaimCurrent(claim) &&
            isRoomCredentialRefreshReservationCurrent(refreshReservation);
          const canPublishRoomResponse = (): boolean => {
            if (!hasCurrentRoomResponseLease()) return false;
            const currentRoom = (api.getState() as State).rooms.find(
              (room) => room.url === plan.roomUrl,
            );
            return (
              currentRoom !== undefined &&
              currentRoom.signalingActive !== false &&
              (!isUUID(currentRoom.id) || currentRoom.id === plan.roomId) &&
              currentRoom.roomResponseGeneration < plan.requestGeneration
            );
          };
          const committed = await runRoomResponseCommitExclusive(() =>
            getRoomIceConfigurationMutex(plan.roomUrl).runExclusive(
              async () => {
                const freshState = api.getState() as State;
                const replanned = planRoomResponse(
                  message,
                  freshState.rooms,
                  claim,
                  freshState.signalingServer.serverUrl,
                );
                if (!replanned.accepted)
                  throw new Error(`roomRequest: ${replanned.reason}`);
                plan = replanned;

                return await commitRoomResponsePlan(
                  plan,
                  async (roomId, rtcConfig, failurePolicy) => {
                    await api
                      .dispatch(
                        webrtcApi.endpoints.applyRoomConfiguration.initiate(
                          {
                            roomId,
                            rtcConfig,
                            restartIce: false,
                            failurePolicy,
                          },
                          { track: false },
                        ),
                      )
                      .unwrap();
                  },
                  canPublishRoomResponse,
                  () => {
                    api.dispatch(plan.action);
                    const appliedRoom = (api.getState() as State).rooms.find(
                      (room) => room.url === plan.roomUrl,
                    );
                    if (
                      !appliedRoom ||
                      appliedRoom.id !== plan.roomId ||
                      appliedRoom.roomResponseGeneration !==
                        plan.requestGeneration
                    )
                      return false;
                    if (!hasCurrentRoomResponseLease()) return false;

                    finalizeRoomCredentialRefresh(
                      refreshReservation,
                      plan.expiresAtUnixSeconds,
                      () =>
                        requestRoomFromSignaling(api, plan.roomUrl, (request) =>
                          sendRoomRequestMessage(api, request),
                        ),
                      async () => {
                        const expiresAtUnixSeconds = plan.expiresAtUnixSeconds;
                        if (expiresAtUnixSeconds === null) return;
                        await getRoomIceConfigurationMutex(
                          plan.roomUrl,
                        ).runExclusive(async () => {
                          api.dispatch(
                            expireRoomTurnCredentials({
                              roomUrl: plan.roomUrl,
                              expiresAtUnixSeconds,
                              requestGeneration: plan.requestGeneration,
                            }),
                          );
                          const room = (api.getState() as State).rooms.find(
                            (candidate) => candidate.url === plan.roomUrl,
                          );
                          if (!isExactExpiredTurnGeneration(room, plan)) return;
                          await api
                            .dispatch(
                              webrtcApi.endpoints.applyRoomConfiguration.initiate(
                                {
                                  roomId: room.id,
                                  rtcConfig: room.rtcConfig,
                                  restartIce: false,
                                  failurePolicy: "close",
                                },
                                { track: false },
                              ),
                            )
                            .unwrap();
                        });
                      },
                    );
                    return completeRoomResponse({
                      roomUrl: plan.roomUrl,
                      roomId: plan.roomId,
                      roomRequestId: plan.roomRequestId,
                      requestGeneration: plan.requestGeneration,
                      expiresAtUnixSeconds: plan.expiresAtUnixSeconds,
                    });
                  },
                  (roomUrl) =>
                    (api.getState() as State).rooms.find(
                      (room) => room.url === roomUrl,
                    ),
                  (previous) => {
                    api.dispatch(
                      rollbackRoomResponse({
                        roomUrl: plan.roomUrl,
                        failedRoomId: plan.roomId,
                        failedRequestGeneration: plan.requestGeneration,
                        previousRoomId: previous.id,
                        previousRequestGeneration:
                          previous.roomResponseGeneration,
                        previousTurnCredentials:
                          previous.signalingTurnCredentials,
                        previousSignalingActive: previous.signalingActive,
                      }),
                    );
                  },
                );
              },
            ),
          );
          if (!committed)
            throw new Error("roomRequest: atomic room transition was rejected");
        } catch (error) {
          clearRoomCredentialRefreshIfOwned(refreshReservation);
          releaseRoomIceConfigurationMutex(plan.roomUrl);
          rejectRoomResponse(
            plan.roomUrl,
            plan.roomRequestId,
            error instanceof Error
              ? error
              : new Error("roomRequest: failed to apply ICE configuration"),
          );
          break;
        }

        if (!isCurrentSocket()) break;
        // A negotiationneeded event raised while offline may not fire again.
        // Resume only after this socket has committed fresh room membership.
        for (const peer of snapshotPeerConnections())
          if (peer.roomId === plan.roomId) peer.resumeDeferredNegotiation?.();
        api.dispatch(
          setConnectingToPeers({
            roomId: plan.roomId,
            connectingToPeers: true,
          }),
        );

        break;
      }

      case "challenge": {
        if (!isSignalingChallengeSuccess(message)) {
          console.error("Rejecting malformed or incompatible auth success");
          ws.close(4002, "Malformed signaling authentication frame");
          break;
        }
        const proof = pendingProofs.get(ws);
        if (
          !proof ||
          (api.getState() as State).keyPair.publicKey !== proof.publicKey
        ) {
          ws.close(4002, "Unexpected signaling auth success");
          break;
        }
        pendingProofs.delete(ws);
        api.dispatch(
          setPeerData({
            peerId: message.peerId,
            challenge: proof.challenge,
            signature: proof.signature,
          }),
        );
        if (isCurrentSocket()) api.dispatch(setChallengeId(message));

        break;
      }

      case "peerConnection": {
        if (
          !isProtocolVersionCompatible(message.protocolVersion) ||
          !isUUID(message.peer.id) ||
          !isUUID(message.roomId, 4) ||
          !isCanonicalEd25519Identity(message.peer.publicKey)
        )
          break;
        const blacklisted = await getDBPeerIsBlacklisted(
          message.peer.publicKey,
        );
        if (!isCurrentSocket()) break;

        if (blacklisted) break;

        const { keyPair, rooms } = api.getState() as State;

        const roomIndex = findActiveSignalingRoomIndex(rooms, message.roomId);
        if (roomIndex === -1) break;

        if (rooms[roomIndex].onlyConnectWithKnownAddresses) {
          const inAddressBook = await getDBAddressBookEntry(
            message.peer.publicKey,
          );
          if (!isCurrentSocket()) break;

          if (!inAddressBook) break;
        }

        if (!isCurrentSocket()) break;
        // The requester's live socket asked for peers: it is present.
        api.dispatch(
          notePeerPresence({
            roomId: message.roomId,
            peerId: message.peer.id,
            socketGeneration: message.peer.socketGeneration,
            evidence: "session",
          }),
        );
        await api.dispatch(
          signalingServerApi.endpoints.sendMessage.initiate(
            {
              content: {
                type: "peerConnection",
                roomId: message.roomId,
                fromPeerId: keyPair.peerId,
                toPeerId: message.peer.id,
                protocolVersion: SIGNALING_PROTOCOL_VERSION,
              },
            },
            { track: false },
          ),
        );

        break;
      }

      case "peerLeft": {
        const report = parsePeerLeft(message);
        if (!report) {
          console.error("Rejecting malformed peer departure");
          break;
        }
        const { keyPair, rooms } = api.getState() as State;
        const roomIndex = findActiveSignalingRoomIndex(rooms, report.roomId);
        if (
          roomIndex === -1 ||
          report.peerId === keyPair.peerId ||
          !isRoomMember(rooms[roomIndex], report.peerId)
        ) {
          console.error(
            "Rejecting a peer departure for this client, an unknown peer or an unknown room",
          );
          break;
        }
        // The server cannot remove a peer on its own word: an authenticated
        // edge is the peers' own, and a hostile server could otherwise end
        // any edge it likes. Read the edge state synchronously, with no await
        // before the reducer applies it.
        const edges = snapshotPeerConnections().filter(
          (connection) =>
            connection.roomId === report.roomId &&
            connection.withPeerId === report.peerId,
        );
        const edgeConnected = edges.some(isConnectedEdge);
        const verdict = planPeerDeparture(
          rooms[roomIndex],
          report,
          keyPair.peerId,
          edgeConnected,
        );
        if (verdict === "ignore") {
          debugLog(
            "[handleWebSocketMessage] Ignoring a departure of an earlier session",
          );
          break;
        }
        api.dispatch(peerDeparted({ ...report, edgeConnected }));
        // A member that is removed has departed for good: the socket
        // generations retired on its edge are forgotten with it.
        if (verdict === "remove")
          clearRetiredPeerSocketGenerations(report.roomId, report.peerId);
        // "left" with no connected edge: a negotiation still in progress is
        // abandoned, so it is not completed against a departed member.
        if (verdict === "remove" && edges.length > 0)
          await api.dispatch(
            webrtcApi.endpoints.disconnectFromPeer.initiate(
              {
                roomId: report.roomId,
                peerId: report.peerId,
              },
              { track: false },
            ),
          );

        break;
      }

      case "peers": {
        if (
          !isProtocolVersionCompatible(message.protocolVersion) ||
          !isUUID(message.roomId) ||
          !Array.isArray(message.peers)
        ) {
          console.error("Rejecting incompatible or malformed peer roster");
          break;
        }
        debugLog("[handleWebSocketMessage] Received peers response:", {
          roomId: message.roomId,
          peersCount: message.peers.length,
        });
        const { keyPair, rooms } = api.getState() as State;
        const roomIndex = findActiveSignalingRoomIndex(rooms, message.roomId);

        if (roomIndex > -1) {
          if (message.rosterKind === "snapshot") {
            const isCurrentSnapshot = () =>
              isCurrentSocket() &&
              signalingPeerRequestDebouncer.isCurrentRosterRequest(
                message.roomId,
                message.rosterRequestId,
              ) &&
              findActiveSignalingRoomIndex(
                (api.getState() as State).rooms,
                message.roomId,
              ) !== -1;
            if (!isCurrentSnapshot()) break;
            const members = parsePeerRosterSnapshot(message.peers, keyPair);
            const eligible = [];
            for (const member of members) {
              if (await getDBPeerIsBlacklisted(member.peerPublicKey)) continue;
              if (!isCurrentSnapshot()) return;
              if (
                rooms[roomIndex].onlyConnectWithKnownAddresses &&
                !(await getDBAddressBookEntry(member.peerPublicKey))
              )
                continue;
              if (!isCurrentSnapshot()) return;
              eligible.push(member);
            }
            // A member's edge can finish its handshake during the reads above.
            const livePeerConnections = snapshotPeerConnections();
            if (
              eligible
                .map((member) =>
                  refusesPeerKeyChange(
                    api.dispatch,
                    livePeerConnections,
                    message.roomId,
                    member.peerId,
                    member.peerPublicKey,
                  ),
                )
                .includes(true)
            )
              break;
            if (
              isCurrentSnapshot() &&
              signalingPeerRequestDebouncer.completeRosterRequest(
                message.roomId,
                message.rosterRequestId,
              )
            ) {
              signalingPeerRequestDebouncer.confirmRosterSnapshots();
              api.dispatch(
                setKnownRoomPeers({ roomId: message.roomId, peers: eligible }),
              );
              // A snapshot is membership, offline members included: it ends a
              // "left" report, and an "offline" one only for a member it
              // shows on a newer socket (notedPeerPresence).
              for (const member of eligible)
                api.dispatch(
                  notePeerPresence({
                    roomId: message.roomId,
                    peerId: member.peerId,
                    socketGeneration: message.peers.find(
                      (peer) => peer.id === member.peerId,
                    )?.socketGeneration,
                    evidence: "membership",
                  }),
                );
            }
            break;
          }
          if (
            message.rosterKind !== undefined &&
            message.rosterKind !== "delta"
          )
            break;
          // The server emits one accepted peer at a time. These are deltas,
          // never authoritative snapshots: an absent member is not a leave.
          const mergedPeers = mergePeerRosterDelta(
            rooms[roomIndex].peers,
            message.peers,
            keyPair,
          );
          const len = message.peers.length;
          if (len === 0) break;

          const canOnlyConnectToKnownPeers =
            rooms[roomIndex].onlyConnectWithKnownAddresses;

          for (let i = 0; i < len; i++) {
            if (
              message.peers[i].publicKey === keyPair.publicKey ||
              message.peers[i].id === keyPair.peerId ||
              !isUUID(message.peers[i].id) ||
              !isCanonicalEd25519Identity(message.peers[i].publicKey)
            )
              continue;

            const accepted = mergedPeers.some(
              (peer) =>
                peer.peerId === message.peers[i].id &&
                peer.peerPublicKey === message.peers[i].publicKey,
            );
            if (!accepted) continue;

            const blacklisted = await getDBPeerIsBlacklisted(
              message.peers[i].publicKey,
            );
            if (!isCurrentSocket()) return;
            if (blacklisted) continue;

            if (canOnlyConnectToKnownPeers) {
              const p = await getDBAddressBookEntry(message.peers[i].publicKey);
              if (!isCurrentSocket()) return;

              if (!p) continue;
            }

            const currentRooms = (api.getState() as State).rooms;
            const activeIndex = findActiveSignalingRoomIndex(
              currentRooms,
              message.roomId,
            );
            if (!isCurrentSocket() || activeIndex === -1) return;
            if (
              hasTerminalPeerHandshakeFailure(
                currentRooms[activeIndex].handshakeStatusByPeer,
                message.peers[i].id,
                message.peers[i].publicKey,
              )
            )
              continue;
            api.dispatch(
              setPeer({
                roomId: message.roomId,
                peerId: message.peers[i].id,
                peerPublicKey: message.peers[i].publicKey,
              }),
            );
            // The peer's live socket accepted an introduction: it is present,
            // whatever an earlier `peerLeft` said.
            api.dispatch(
              notePeerPresence({
                roomId: message.roomId,
                peerId: message.peers[i].id,
                socketGeneration: message.peers[i].socketGeneration,
                evidence: "session",
              }),
            );
            await api.dispatch(
              webrtcApi.endpoints.connectWithPeer.initiate(
                {
                  roomId: message.roomId,
                  peerId: message.peers[i].id,
                  peerPublicKey: message.peers[i].publicKey,
                  // Read RAW, not from mergedPeers: that projection drops the
                  // field and skips peer ids it already knows. Advisory only —
                  // the roster is re-sent on join, on re-dial and on reconcile,
                  // and a signaling socket now reconnects on its own, so a
                  // healthy edge routinely sees a changed generation here and
                  // must survive it (C4).
                  peerSocketGeneration: message.peers[i].socketGeneration,
                  peerSocketGenerationSource: "roster",
                  rtcConfig: rooms[roomIndex].rtcConfig,
                },
                { track: false },
              ),
            );
          }
        }

        break;
      }

      case "description": {
        if (
          !isProtocolVersionCompatible(message.protocolVersion) ||
          !isUUID(message.fromPeerId) ||
          !isCanonicalEd25519Identity(message.fromPeerPublicKey) ||
          !isUUID(message.roomId) ||
          !isBoundedDescription(message.description)
        ) {
          if (!isProtocolVersionCompatible(message.protocolVersion))
            console.error(
              "Rejecting SDP with an incompatible signaling version",
            );
          break;
        }
        const blacklisted = await getDBPeerIsBlacklisted(
          message.fromPeerPublicKey,
        );
        if (!isCurrentSocket()) break;

        if (!blacklisted) {
          const { rooms } = api.getState() as State;
          const roomIndex = findActiveSignalingRoomIndex(rooms, message.roomId);
          if (roomIndex === -1) break;

          const canOnlyConnectToKnownPeers =
            rooms[roomIndex].onlyConnectWithKnownAddresses;

          if (canOnlyConnectToKnownPeers) {
            const p = await getDBAddressBookEntry(message.fromPeerPublicKey);
            if (!isCurrentSocket()) break;

            if (!p) break;
          }

          if (!isCurrentSocket()) break;
          await api.dispatch(
            webrtcApi.endpoints.setDescription.initiate(
              {
                peerId: message.fromPeerId,
                peerPublicKey: message.fromPeerPublicKey,
                roomId: message.roomId,
                description: message.description,
                rtcConfig: rooms[roomIndex].rtcConfig,
              },
              { track: false },
            ),
          );
        }

        break;
      }

      case "candidate": {
        if (
          !isProtocolVersionCompatible(message.protocolVersion) ||
          !isUUID(message.fromPeerId) ||
          !isUUID(message.roomId) ||
          !isBoundedIceCandidate(message.candidate)
        ) {
          console.error("Rejecting malformed or incompatible ICE signaling");
          break;
        }
        const { rooms } = api.getState() as State;
        const roomIndex = findActiveSignalingRoomIndex(rooms, message.roomId);
        if (roomIndex === -1) break;
        const room = rooms[roomIndex];
        const peer =
          room.peers.find((entry) => entry.peerId === message.fromPeerId) ??
          room.knownPeers?.find((entry) => entry.peerId === message.fromPeerId);
        // A candidate can precede the description naming its sender's key.
        // Such ICE is bounded and queued only. Admission of the transport and
        // opening its ratchet gate both require the public identity key.
        if (
          peer &&
          ((await getDBPeerIsBlacklisted(peer.peerPublicKey)) ||
            (room.onlyConnectWithKnownAddresses &&
              !(await getDBAddressBookEntry(peer.peerPublicKey))))
        )
          break;
        if (!isCurrentSocket()) break;
        await api.dispatch(
          webrtcApi.endpoints.setCandidate.initiate(
            {
              peerId: message.fromPeerId,
              roomId: message.roomId,
              candidate: message.candidate,
            },
            { track: false },
          ),
        );

        break;
      }

      case "connection": {
        const { keyPair, rooms } = api.getState() as State;
        const roomIndex = findActiveSignalingRoomIndex(rooms, message.roomId);
        if (
          isProtocolVersionCompatible(message.protocolVersion) &&
          isUUID(keyPair.peerId) &&
          isHexadecimal(keyPair.challenge) &&
          isHexadecimal(keyPair.signature) &&
          // keyPair.signature.length === 1024 &&
          keyPair.signature.length === 128 &&
          keyPair.challenge.length === 64 &&
          isUUID(message.fromPeerId) &&
          isCanonicalEd25519Identity(message.fromPeerPublicKey) &&
          message.fromPeerId !== keyPair.peerId &&
          message.fromPeerPublicKey !== keyPair.publicKey &&
          isUUID(message.roomId) &&
          roomIndex > -1 &&
          areCanonicalConnectionLabels(message.labels)
        ) {
          const blacklisted = await getDBPeerIsBlacklisted(
            message.fromPeerPublicKey,
          );
          if (!isCurrentSocket()) break;
          if (blacklisted) break;

          if (rooms[roomIndex].onlyConnectWithKnownAddresses) {
            const known = await getDBAddressBookEntry(
              message.fromPeerPublicKey,
            );
            if (!isCurrentSocket()) break;
            if (!known) break;
          }

          if (!isCurrentSocket()) break;
          await establishSignaledConnection(
            message,
            rooms[roomIndex].rtcConfig,
            {
              recordPeer: (peer) => {
                if (!isCurrentSocket()) return;
                api.dispatch(setPeer(peer));
                // The peer is dialling from its live socket.
                api.dispatch(
                  notePeerPresence({
                    roomId: peer.roomId,
                    peerId: peer.peerId,
                    socketGeneration: message.fromPeerSocketGeneration,
                    evidence: "session",
                  }),
                );
              },
              recordChannel: (channel) => {
                if (!isCurrentSocket()) return;
                api.dispatch(setChannel(channel));
                debugLog(
                  `Connected with ${keyPair.peerId} on websocket channel ${channel.label}`,
                );
              },
              ensureConnection: async (params) => {
                if (!isCurrentSocket()) return;
                await api
                  .dispatch(
                    webrtcApi.endpoints.connectWithPeer.initiate(params, {
                      track: false,
                    }),
                  )
                  .unwrap();
              },
            },
          );
        } else if (!isProtocolVersionCompatible(message.protocolVersion)) {
          console.error(
            "Rejecting peer with an incompatible signaling version",
          );
        }

        break;
      }

      case "error": {
        console.error("Signaling server returned an error");

        break;
      }

      default: {
        console.error("Unknown signaling message type");

        break;
      }
    }
  } catch {
    // Parser exceptions may include text from the incoming frame.
    console.error("[p2party] Signaling message handling failed");
    return;
  }
};

export default handleWebSocketMessage;
