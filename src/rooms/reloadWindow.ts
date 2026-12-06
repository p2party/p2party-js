/** How long a reloaded tab may resume a room it had open. */
export const ROOM_RELOAD_MINUTES = 15;
const lifetime = ROOM_RELOAD_MINUTES * 60_000;

export const roomReloadDeadline = () => Date.now() + lifetime;
export const freshRoomReload = (expires: number) =>
  Number.isSafeInteger(expires) &&
  expires > Date.now() &&
  expires <= roomReloadDeadline();

// Both APIs expose the navigation kind without reading the original invite URL.
export function isDocumentReload() {
  const kind = window.navigation?.activation?.navigationType;
  if (kind) return kind === "reload";
  return performance.navigation?.type === 1;
}
