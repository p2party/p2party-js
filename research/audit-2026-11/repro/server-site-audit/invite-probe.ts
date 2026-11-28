// No network, no DB: the SDK is imported for its pure codec only; localStorage is stubbed.
setTimeout(() => { console.log("GUARD: forced exit after 40s"); process.exit(2); }, 40000);
const stored = new Map<string, string>();
Object.defineProperty(globalThis, "localStorage", {
  value: {
    get length() { return stored.size; },
    clear: () => stored.clear(),
    getItem: (k: string) => stored.get(k) ?? null,
    key: (i: number) => [...stored.keys()][i] ?? null,
    removeItem: (k: string) => { stored.delete(k); },
    setItem: (k: string, v: string) => { stored.set(k, v); },
  },
});
const { resolveRoomInvite, roomInvitePath } = await import(
  "../p2party.com/src/protocol/roomAccess.ts"
);
const { immediateRoomPolicy } = await import(
  "../p2party.com/src/protocol/v4.ts"
);
const { resolveUniversalLinkTarget } = await import(
  "../p2party.com/src/protocol/universalLink.ts"
);
const cap = "00".repeat(31) + "2a"; // synthetic capability
const path = roomInvitePath(cap, immediateRoomPolicy("pin"));
const hash = path.slice(path.indexOf("#"));
const show = (label: string, search: string, h = hash) => {
  const r = resolveRoomInvite("/r", h, search);
  console.log(label.padEnd(34), "->", r.kind, r.kind === "invalid" ? `| ${r.error}` : r.kind === "valid" ? `| roomUrl===capability hex: ${r.roomUrl === cap}` : "");
};
console.log("invite path:", path);
show("clean link", "");
show("?utm_source=newsletter", "?utm_source=newsletter");
show("?fbclid=IwAR0", "?fbclid=IwAR0");
show("?gclid=x", "?gclid=x");
show("?ref=share (messenger wrapper)", "?ref=share");
show("fragment + &utm_source in hash", "", hash + "&utm_source=x");
console.log("universal link w/ utm:", resolveUniversalLinkTarget(`https://p2party.com/r?utm_source=x${hash}`));
console.log("localStorage key names for this room:", "alertIsOpenInRoom" + String(cap), "|", "pressedCancelButtonInRoom" + String(cap));
process.exit(0);
