// What a page that keeps an identity imports: the identity entry of
// @p2party/session, and the purge of @p2party/rooms, which deletes the
// identity with everything the rooms store.
import { p2party } from "@p2party/session/identity";
import { purge } from "@p2party/rooms";

export default { ...p2party, purge };
