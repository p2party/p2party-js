import { evaluateLocalAdmissibleProjectionSemanticsV1 } from "../../../src/rendezvous/localAdmissibleProject";
import type { PairDriver } from "../../../src/rendezvous/pairDriver";
import { compareBytes } from "../../../src/rendezvous/transportCandidates";
import type { LibCrypto } from "../../../src/crypto/libcrypto";

/** The three-client experiment treats its independently known public keys as contacts. */
export function projectThreeContacts(
  scan: NonNullable<ReturnType<PairDriver["roomRosterSnapshot"]>>,
  contacts: readonly Uint8Array[],
  denied: readonly Uint8Array[] = [],
  module?: LibCrypto,
) {
  return evaluateLocalAdmissibleProjectionSemanticsV1(
    {
      ...scan,
      frontendControls: {
        version: 1,
        policyGeneration: 1n,
        onlyConnectWithKnownPeers: true,
        allowedStableIdentityKeys: [...contacts].sort(compareBytes),
        deniedStableIdentityKeys: [...denied].sort(compareBytes),
        deniedRoomIdentityCommitments: [],
      },
      plannerAndExplicitState: {
        version: 1,
        roomContextId: scan.roomContextId,
        plannerPolicy: {
          version: 1,
          mode: "sparse-ring",
          sparseRadius: 1,
          maxProvisionalEdges: 4,
          maxActiveStableEdges: 2,
          fullMeshMaxMembers: 3,
          allowOnDemandEdges: true,
        },
        requestedExplicitPeerIds: [],
        provisionalEdges: [],
        activeStableEdges: [],
      },
      maxRetainedValidOperationsPerRoom: 128,
      maxPairLedgerEntriesPerRoom: 32,
    },
    module,
  );
}
