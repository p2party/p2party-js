import { purgeStorage } from "@p2party/session/identity";
import { forgetStoredRows, ROOM_PURGE_TARGETS } from "./browserStorage";

/**
 * Delete everything p2party stores on this origin: the identity and its
 * database, the rooms kept for a reload, the received files in the origin's
 * private file system, the room preferences in localStorage, and this tab's
 * reload handoffs in sessionStorage. Close the page's rooms first: a room
 * still open keeps writing. A file the browser refuses to remove makes this
 * reject with one StorageFailedError (`failures`: each file and the
 * browser's error for it) after everything else was done.
 */
export const purge = (): Promise<void> =>
  purgeStorage(ROOM_PURGE_TARGETS, () => forgetStoredRows());
