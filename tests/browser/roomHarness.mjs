/* global Bun, Buffer */
/**
 * Shared helpers for the room's browser harnesses.
 *
 * Builds tests/browser/room.fixture.ts for the browser, serves it and the
 * SDK's libcrypto.wasm on 127.0.0.1, and opens each member in its own
 * Chromium context. Every page counts what it hands to
 * `RTCDataChannel.prototype.send` (strings by UTF-8 length, binary by byte
 * length), per channel and in total, and every group record it sends, by
 * kind. A page may not contact anything but the harness server, the STUN
 * servers a test gives it and the signaling servers of a door: members meet
 * through codes passed by `page.evaluate`. Every page records the ICE
 * servers of each peer connection it makes, each description and candidate
 * it applies, and its own local descriptions, for the R1 and R2 checks.
 *
 * Playwright is not an SDK dependency. Set PLAYWRIGHT_MODULE to an installed
 * copy's entry, for example `.../node_modules/playwright/index.mjs`.
 */
import { readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import { resolve } from "node:path";
import process from "node:process";

const root = resolve(import.meta.dir, "../..");

/**
 * A signaling server admits 10 knocks a minute from one address, in windows
 * of a minute (p2party-server src/door/knockLimits.ts), and every page here
 * knocks from 127.0.0.1. A run that starts within a minute of another's
 * knocks shares that minute's budget: a knock past it is turned away
 * (`doorBusy`) until the window ends, and a join measures the server's wait.
 * Every page notes when it last knocked at a server, in a file per server
 * that all runs of this harness share.
 */
const knockNote = (url) =>
  resolve(
    os.tmpdir(),
    "p2party-harness-knock-" + new URL(url).host.replace(/[^\w.-]/gu, "_"),
  );
/** Wait until a minute after the last knock any run of this harness made at
 * the signaling server `url`: this run's knocks then have the whole budget. */
export async function knockWindow(url) {
  let last = 0;
  try {
    last = Number(readFileSync(knockNote(url), "utf8")) || 0;
  } catch {
    // No knock yet.
  }
  const wait = last + 60_000 - Date.now();
  if (wait <= 0) return;
  console.error(`Waiting ${Math.ceil(wait / 1000)} s for the knock budget.`);
  await Bun.sleep(wait);
}

/** The hosted stores of the fixture's pilot (tests/rooms/fixtures). */
const STORES = [
  "https://validator-1.p2party.com",
  "https://validator-2.p2party.com",
];

/**
 * `stores`: the origin of a local p2party-server with the introduce role
 * (`P2PARTY_ROLES=signal,introduce`). Pages then reach the pilot's two
 * stores there, told apart by Host as the hosted gateway tells them, and
 * load the blind-discovery module built from examples/browser-rendezvous,
 * so that a room's private introductions run as on the site.
 *
 * `mdns`: Chromium as shipped, hiding each page's local addresses behind
 * mDNS names, with no loopback candidates. Each page keeps the connections
 * it makes in `window.pcs`, and resolves the names it is given itself, to
 * this machine's network address, as mDNS on one network would (the
 * system's own resolver may not answer a headless browser); a page opened
 * with `resolves: false` cannot resolve them, as on a network that does
 * not carry mDNS.
 */
/** This machine's first IPv4 address on a network, for `mdns`. */
function lanAddress() {
  for (const list of Object.values(os.networkInterfaces()))
    for (const entry of list ?? [])
      if (entry.family === "IPv4" && !entry.internal) return entry.address;
  throw new Error("The mDNS harness needs a network address.");
}

/**
 * Deliver every message `channel` brings `hold` ms late, in the order it
 * came. Runs in the page: its source is injected (roomHold.browser.mjs
 * tests it).
 */
export function holdMessages(channel, hold) {
  const late = new WeakSet();
  // One queue and one timer: a timer per message would round its delay to
  // whole milliseconds and could swap two messages less than 1 ms apart.
  const held = [];
  let timer;
  const release = () => {
    timer = undefined;
    while (held.length && held[0].due <= performance.now()) {
      const again = new MessageEvent("message", { data: held.shift().data });
      late.add(again);
      channel.dispatchEvent(again);
    }
    if (held.length)
      timer = setTimeout(release, Math.ceil(held[0].due - performance.now()));
  };
  channel.addEventListener("message", (event) => {
    if (late.has(event)) return;
    event.stopImmediatePropagation();
    held.push({ data: event.data, due: performance.now() + hold });
    timer ??= setTimeout(release, hold);
  });
}
/** Hold the first room link this page is offered (`holdMessages`). Runs in
 * the page, as an init script on each load. */
function holdFirstRoomLink(hold, holdMessages) {
  let slowed = false;
  const RTC = window.RTCPeerConnection;
  window.RTCPeerConnection = class extends RTC {
    constructor(...config) {
      super(...config);
      this.addEventListener("datachannel", ({ channel }) => {
        if (slowed || !channel.label.startsWith("p2party-incremental-group-v"))
          return;
        slowed = true;
        holdMessages(channel, hold);
      });
    }
  };
}

export async function openHarness({ stores, mdns = false } = {}) {
  const { chromium } = await import(
    process.env.PLAYWRIGHT_MODULE ?? "playwright"
  );
  const bundle = await Bun.build({
    entrypoints: [resolve(root, "tests/browser/room.fixture.ts")],
    target: "browser",
    format: "esm",
    conditions: ["p2party-source"],
    define: { "process.env": '{"NODE_ENV":"production"}' },
  });
  if (!bundle.success)
    throw new Error(bundle.logs.map((log) => log.message).join(", "));
  // As examples/browser-rendezvous/build.sh builds it.
  const discovery =
    stores &&
    (await Bun.build({
      entrypoints: [resolve(root, "examples/browser-rendezvous/trial.ts")],
      target: "browser",
      format: "esm",
      conditions: ["p2party-source"],
      define: {
        "process.env.NODE_ENV": '"production"',
        global: "globalThis",
      },
      banner:
        'const process={env:{NODE_ENV:"production"},versions:{},platform:"browser",nextTick:(callback,...args)=>queueMicrotask(()=>callback(...args))};',
    }));
  if (discovery && !discovery.success)
    throw new Error(discovery.logs.map((log) => log.message).join(", "));
  const wasm = Bun.file(resolve(root, "packages/crypto/src/libcrypto.wasm"));
  if (!(await wasm.exists()))
    throw new Error("Build packages/crypto/src/libcrypto.wasm first.");
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const path = new URL(request.url).pathname;
      if (path === "/room.js")
        return new Response(bundle.outputs[0], {
          headers: { "content-type": "text/javascript" },
        });
      if (path === "/discovery.mjs" && discovery)
        return new Response(discovery.outputs[0], {
          headers: { "content-type": "text/javascript" },
        });
      if (path === "/libcrypto.wasm")
        return new Response(wasm, {
          headers: { "content-type": "application/wasm" },
        });
      return path === "/"
        ? new Response("<!doctype html><title>Room harness</title>", {
            headers: { "content-type": "text/html" },
          })
        : new Response(null, { status: 404 });
    },
  });
  if (server.port <= 5000) {
    await server.stop(true);
    throw new Error("The harness server must listen above port 5000.");
  }
  const browser = await chromium.launch({
    args: mdns
      ? []
      : [
          "--disable-features=WebRtcHideLocalIpsWithMdns",
          "--allow-loopback-in-peer-connection",
        ],
  });
  const origin = server.url.origin;
  // Requests a page tried outside the harness, and sockets it opened.
  const strays = [];
  const peers = [];

  /** One member in its own browser context. `allowDirect: false` keeps it
   * linked to the coordinator only. */
  async function newPeer(
    groupId,
    name,
    founder = false,
    allowDirect = true,
    options = {},
  ) {
    const context = await browser.newContext();
    if (options.setupContext) await options.setupContext(context);
    // `hold`: everything this page's first room link brings arrives `hold`
    // ms late, on each load of the page (as in the site's one-room test).
    if (options.hold)
      await context.addInitScript({
        content: `(${holdFirstRoomLink})(${Number(options.hold)}, ${holdMessages});`,
      });
    if (mdns)
      await context.addInitScript(
        ({ address }) => {
          const Native = window.RTCPeerConnection;
          const rename = (text) =>
            text.replace(/\b([0-9a-f-]{36})\.local\b/gu, (_, id) =>
              address ? address : "nobody-" + id.slice(7) + ".local",
            );
          window.pcs = [];
          // Each connection's selected pair as it connects: candidate types,
          // and whether the browser shows the remote address at all.
          window.pairs = [];
          window.RTCPeerConnection = class extends Native {
            constructor(...config) {
              super(...config);
              window.pcs.push(this);
              this.addEventListener("connectionstatechange", async () => {
                if (this.connectionState !== "connected") return;
                const stats = await this.getStats();
                for (const row of stats.values()) {
                  if (row.type !== "transport" || !row.selectedCandidatePairId)
                    continue;
                  const pair = stats.get(row.selectedCandidatePairId);
                  const local = stats.get(pair?.localCandidateId);
                  const remote = stats.get(pair?.remoteCandidateId);
                  window.pairs.push({
                    local: local?.candidateType,
                    remote: remote?.candidateType,
                    remoteAddress: remote?.address ? "shown" : "hidden",
                  });
                }
              });
            }
            setRemoteDescription(description) {
              return super.setRemoteDescription(
                description && {
                  type: description.type,
                  sdp: rename(description.sdp ?? ""),
                },
              );
            }
            addIceCandidate(candidate) {
              if (!candidate?.candidate)
                return super.addIceCandidate(candidate);
              return super.addIceCandidate({
                candidate: rename(candidate.candidate),
                sdpMid: candidate.sdpMid,
                sdpMLineIndex: candidate.sdpMLineIndex,
                usernameFragment: candidate.usernameFragment,
              });
            }
          };
        },
        { address: options.resolves === false ? "" : lanAddress() },
      );
    await context.route("**/*", async (route) => {
      const url = new URL(route.request().url());
      if (url.origin === origin) return route.continue();
      if (stores && STORES.includes(url.origin)) {
        const response = await route
          .fetch({
            url: stores + url.pathname + url.search,
            headers: { ...route.request().headers(), host: url.host },
          })
          .catch(() => undefined);
        return response ? route.fulfill({ response }) : route.abort();
      }
      strays.push(name + ": " + url.href);
      // `stall`: such a request is never answered, as by a store that is
      // too slow, instead of failing at once as by a blocked one.
      if (options.stall) return;
      return route.abort();
    });
    const page = await context.newPage();
    page.on("websocket", (socket) => strays.push(name + ": " + socket.url()));
    await page.goto(origin);
    // A slower processor, as a stand-in for a phone: Chromium's own CPU
    // throttling, by this factor.
    if (options.cpu)
      await (
        await context.newCDPSession(page)
      ).send("Emulation.setCPUThrottlingRate", { rate: options.cpu });
    const sockets = [];
    page.on("websocket", (socket) => {
      // The kinds of frame the server sent, for a report that explains a
      // failure.
      const entry = { url: socket.url(), closed: false, received: [] };
      socket.on("framereceived", ({ payload }) => {
        try {
          const frame = JSON.parse(String(payload));
          entry.received.push(
            frame.type + (frame.reason ? ":" + frame.reason : ""),
          );
          // An operator's relay grant, for a test whose TURN server must
          // learn it (roomRelay.browser.mjs).
          if (frame.type === "relay-grant" && frame.result?.username)
            options.onRelayGrant?.(frame.result);
        } catch {
          entry.received.push("?");
        }
      });
      socket.on("framesent", ({ payload }) => {
        try {
          if (JSON.parse(String(payload)).type === "doorKnock")
            writeFileSync(knockNote(socket.url()), String(Date.now()));
        } catch {
          // Not a JSON frame.
        }
      });
      sockets.push(entry);
      socket.on("close", () => {
        entry.closed = true;
      });
    });
    const args = {
      groupId,
      name,
      founder,
      allowDirect,
      discovery: !!stores,
      recovery: options.recovery,
      volunteerTexts: options.volunteerTexts,
      recoveryOperators: options.recoveryOperators,
      reload: options.reload,
      fakeEnvelopes: !!options.fakeEnvelopes,
      door: options.door,
      arrive: options.arrive,
      link: options.link,
      cut: options.cut,
      vault: options.vault,
      seatWaitMs: options.seatWaitMs,
      lookupUrls: options.lookupUrls,
      useStun: options.useStun,
      relayOnly: options.relayOnly,
      turn: options.turn,
    };
    const card = await page.evaluate(start, args);
    const peer = {
      p: page,
      card,
      context,
      name,
      sockets,
      /** Reload the page, as a phone's browser does with a tab it put
       * away, and open the room again from what the page handed over as it
       * went (`reload`). Resolves once the reloaded room is open. */
      async reload() {
        await page.reload();
        return page.evaluate(start, { ...args, resume: true });
      },
    };
    peers.push(peer);
    return peer;
  }

  async function close() {
    await Promise.allSettled(peers.map((peer) => peer.context.close()));
    await browser.close();
    await server.stop(true);
  }

  return { origin, browser, strays, newPeer, close };
}

/** Runs in the page: install the counters, then open the room. */
async function start(a) {
  // Every connection this page makes, and whether it had a TURN server.
  // `relayOnly`: this browser's network lets nothing through but a relay,
  // so a connection gathers relay candidates or none at all. A test sets
  // `window.blockLinks` to make every new connection that way for a while.
  window.pcs = [];
  const NativePeerConnection = RTCPeerConnection;
  // `turn`: a TURN server of the test's own, added to every connection
  // made while `window.testTurn` holds it (the SDK's own use of a relay is
  // what `window.pcs` records).
  window.testTurn = a.turn;
  window.RTCPeerConnection = class extends NativePeerConnection {
    constructor(config = {}) {
      const extra = window.testTurn;
      super({
        ...config,
        ...((a.relayOnly || window.blockLinks) && {
          iceTransportPolicy: "relay",
        }),
        ...(extra && { iceServers: [...(config.iceServers ?? []), extra] }),
      });
      const turn = (config.iceServers ?? []).some((server) =>
        [server.urls].flat().some((url) => /^turns?:/.test(url)),
      );
      window.pcs.push({ pc: this, turn });
    }
  };
  /** Selected candidate types for connected peer connections. */
  window.selectedPaths = async ({ turnOnly = false } = {}) => {
    const paths = [];
    for (const { pc, turn } of window.pcs) {
      if ((turnOnly && !turn) || pc?.connectionState !== "connected") continue;
      const stats = await pc.getStats();
      let selected;
      stats.forEach((row) => {
        if (row.type === "transport" && row.selectedCandidatePairId)
          selected = stats.get(row.selectedCandidatePairId);
      });
      paths.push([
        stats.get(selected?.localCandidateId)?.candidateType,
        stats.get(selected?.remoteCandidateId)?.candidateType,
      ]);
    }
    return paths;
  };
  const api = await import("/room.js");
  api.setup("/libcrypto.wasm", a.discovery);
  const utf8 = new TextEncoder();
  // Every data-channel write, in total and per channel. `identities` names
  // the member at the other end of a channel once a group link has used it.
  const wire = { sent: 0, frames: 0 };
  const channels = new Map();
  const identities = new Map();
  window.wire = wire;
  const nativeSend = RTCDataChannel.prototype.send;
  RTCDataChannel.prototype.send = function (data) {
    const bytes =
      typeof data === "string"
        ? utf8.encode(data).length
        : (data.byteLength ?? data.size);
    wire.sent += bytes;
    wire.frames++;
    const counter = channels.get(this) ?? { sent: 0, frames: 0 };
    counter.sent += bytes;
    counter.frames++;
    channels.set(this, counter);
    return nativeSend.call(this, data);
  };
  // Group records by kind: the encoded record, before its pieces are
  // encrypted and framed. A record that the link refused is counted apart.
  const kinds = {};
  const refused = {};
  window.kinds = kinds;
  window.refused = refused;
  const edges = new Set();
  const groupSend = api.DynamicGroupLink.prototype.send;
  api.DynamicGroupLink.prototype.send = function (frame) {
    edges.add(this);
    const channel = this.link?.channel;
    if (channel && this.peer) identities.set(channel, this.peer.identity);
    const entry = (kinds[frame.kind] ??= { count: 0, bytes: 0 });
    entry.count++;
    try {
      entry.bytes += api.encodeGroupFrame(frame).length;
    } catch {
      // The link itself rejects a record it cannot encode.
    }
    return groupSend.call(this, frame).catch((error) => {
      refused[frame.kind] = (refused[frame.kind] ?? 0) + 1;
      throw error;
    });
  };
  const accept = api.DynamicGroupLink.prototype.accept;
  api.DynamicGroupLink.prototype.accept = function (...args) {
    edges.add(this);
    return accept.apply(this, args);
  };
  // Drop this page's open link to a member, or ask whether one to it is
  // being set up.
  window.dropLink = (identity) => {
    for (const edge of edges)
      if (edge.peer?.identity === identity && edge.ready)
        edge.close("The test dropped this link.");
  };
  window.pendingLink = (identity) =>
    [...edges].some(
      (edge) => edge.peer?.identity === identity && !edge.ready && !edge.ended,
    );
  /** Bytes sent so far: in total, per member at the other end, by kind. */
  window.wireSnapshot = () => {
    for (const edge of edges) {
      const channel = edge.link?.channel;
      if (channel && edge.peer) identities.set(channel, edge.peer.identity);
    }
    const to = {};
    for (const [channel, counter] of channels) {
      const key = identities.get(channel) ?? "unattributed";
      const total = (to[key] ??= { sent: 0, frames: 0 });
      total.sent += counter.sent;
      total.frames += counter.frames;
    }
    return {
      sent: wire.sent,
      frames: wire.frames,
      to,
      kinds: structuredClone(kinds),
      refused: { ...refused },
      links: window.pcs.filter(
        (pc) =>
          pc.connectionState === "connected" && pc.sctp?.state === "connected",
      ).length,
    };
  };
  // Each peer connection's ICE servers, every description and candidate the
  // page applies, and the descriptions it makes (R1 and R2 checks); when
  // each connection was made (`made`).
  const Native = window.RTCPeerConnection;
  window.pcs = [];
  window.made = [];
  window.iceServers = [];
  window.applied = [];
  window.local = [];
  window.RTCPeerConnection = class extends Native {
    constructor(config) {
      super(config);
      window.iceServers.push(
        (config?.iceServers ?? []).flatMap((s) => [s.urls].flat()),
      );
      window.pcs.push(this);
      window.made.push(Math.round(performance.now()));
      this.addEventListener("connectionstatechange", () => {
        if (this.connectionState === "connected")
          window.steps.push(["link", Math.round(performance.now())]);
      });
      this.addEventListener("icegatheringstatechange", () => {
        window.steps.push([
          "gathering-" + this.iceGatheringState,
          Math.round(performance.now()),
        ]);
      });
      this.addEventListener("icecandidate", (event) => {
        if (event.candidate) window.local.push(event.candidate.candidate);
      });
    }
    setRemoteDescription(description) {
      window.applied.push(description?.sdp ?? "");
      return super.setRemoteDescription(description);
    }
    addIceCandidate(candidate) {
      if (candidate?.candidate) window.applied.push(candidate.candidate);
      return super.addIceCandidate(candidate);
    }
    async setLocalDescription(description) {
      await super.setLocalDescription(description);
      window.local.push(this.localDescription?.sdp ?? "");
    }
  };
  // The page's link to `target` closes instead of carrying one frame of
  // `kind` whose proposal is a `proposal` (a commit's certificate, or a
  // seat proof). `target: "candidate"` is the member the change adds or
  // seats. Counted in `window.cuts`.
  window.installCut = ({ target, kind, proposal }) => {
    const send = api.DynamicGroupLink.prototype.send;
    window.cuts = 0;
    api.DynamicGroupLink.prototype.send = function (frame) {
      const p = (frame.cert ?? frame).proposal;
      const subject = p?.type === "add" ? p.grant.member.identity : p?.member;
      if (
        !window.cuts &&
        frame.kind === kind &&
        p?.type === proposal &&
        this.peer?.identity === (target === "candidate" ? subject : target)
      ) {
        window.cuts++;
        this.close("The test cut this link.");
        return Promise.resolve();
      }
      return send.call(this, frame);
    };
  };
  if (a.cut) window.installCut(a.cut);
  // How long a reload may take, as the page decides it (a site's timing).
  const RELOAD = { lifetimeMs: 15 * 60_000 };
  window.steps = [];
  window.chat = [];
  window.files = [];
  window.errors = [];
  window.notices = [];
  // A words-and-PIN door: the signed directory's signal entries.
  const door = a.door && {
    instances: async () => a.door.instances,
    onNotice: (notice) => window.notices.push(notice),
  };
  const open = (groupId, entered, restored) =>
    api.createDynamicGroup(options(groupId, entered, restored));
  // A guest joins as one identity for every attempt of its entry: the
  // retries, a person's "try again" (`window.reopen`), a reload.
  // `vault`: kept as a reload keeps it (GroupReload), in IndexedDB.
  window.seat = api.memorySeat();
  if (a.vault && !a.resume) {
    const { identity, certificate } = await window.seat.own();
    window.seat = await api.GroupReload.create(identity, certificate, RELOAD);
  }
  window.reopen = async () => {
    window.room?.close();
    window.room = await open(a.groupId, undefined, await window.seat.own());
    return window.room.contact;
  };
  // `reload`: the room keeps what a reload needs where a reload finds it
  // (GroupReload), and the page hands it over as it goes, as a site does
  // on `pagehide`: the room's checkpoint, then the room closes.
  if (a.reload) {
    if (a.vault) window.vault = window.seat;
    window.addEventListener("pagehide", () => {
      const state = window.room?.checkpoint();
      // An arrival by words its room has not opened for yet: the words go
      // with its identity, as a site keeps them (a SeatHandoff).
      const joining = !state &&
        a.arrive && {
          joining: {
            version: api.ROLLING_VERSION,
            link: "",
            until: Date.now() + 10 * 60_000,
          },
          words: a.arrive,
        };
      const snapshot =
        (state || joining) &&
        window.vault?.snapshot({
          ...(state ? { state } : joining),
          discovery: "blind",
          recovery: !!a.recovery,
          lookup: false,
          inviterOnly: false,
        });
      // Kept where a reload of this tab finds it, as a site keeps it.
      if (snapshot)
        sessionStorage.setItem(api.GROUP_HANDOFF_KEY, JSON.stringify(snapshot));
      window.room?.close();
      window.vault?.close(true);
    });
  }
  /** The coordinator's reusable invitation link through the hosted
   * stores. Whichever member coordinates the room listens at it (see
   * `serveLink`), as a site's room page does: not while a reloaded page
   * checks that its head is still the room's (`checkingReturnHead`). */
  window.hostLink = async () => {
    const room = window.room;
    const { anchor, head } = room.invitationOrigin();
    const entry = await api.protectGroupEntry(
      api.newGroupEntry(room.groupId, room.view().host, !!a.recovery),
      anchor,
      head,
      undefined,
      true,
    );
    await room.setIntroduction(api.introductionContact(entry));
    window.serveLink();
    return api.groupEntryLink(entry);
  };
  window.serveLink = () => {
    const room = window.room;
    const backup = window.current?.checkingReturnHead
      ? undefined
      : room?.activeIntroduction?.();
    const key = backup?.entry.key;
    if (window.listening?.key === key) return;
    window.listening?.controller.abort();
    window.listening = undefined;
    if (!backup) return;
    const controller = new AbortController();
    window.listening = { key, controller };
    void api
      .listenForGuest({
        group: room,
        entry: backup.entry,
        host: true,
        lookup: false,
        signal: controller.signal,
        onStep: ({ code, problem }) =>
          (code || problem) &&
          window.steps.push([
            "host",
            Math.round(performance.now()),
            problem ?? code,
          ]),
      })
      .catch((error) => {
        if (!controller.signal.aborted)
          window.errors.push("listener: " + String(error));
      })
      .finally(() => {
        if (window.listening?.controller === controller)
          window.listening = undefined;
      });
  };
  if (a.resume) {
    // After a reload: the room as the page left it, then back to its seat.
    const kept = sessionStorage.getItem(api.GROUP_HANDOFF_KEY);
    sessionStorage.removeItem(api.GROUP_HANDOFF_KEY);
    const handoff = kept ? JSON.parse(kept) : undefined;
    if (!handoff?.state && !handoff?.words)
      throw new Error("The reload found no handoff.");
    const restored = await api.GroupReload.restore(handoff, RELOAD);
    window.vault = restored.vault;
    window.steps.push(["restored", Math.round(performance.now())]);
    if (!handoff.state) {
      // Back to the door with the words, as the same identity.
      window.seat = restored.vault;
      a.arrive = handoff.words;
    } else {
      window.room = await open(handoff.state.groupId, undefined, {
        ...restored,
        state: handoff.state,
      });
      window.room.reconnect();
      if (a.recovery) window.serveLink();
      return window.room.contact;
    }
  }
  if (a.arrive) {
    // An arrival: words and a PIN, then the room the door leads to.
    void api
      .enterThroughDoor({
        name: a.arrive.name,
        pin: a.arrive.words,
        instances: a.door.instances,
        seatFor: window.seat,
        group: async (invite, origin, keys, restored) =>
          (window.room = await open(
            invite.groupId,
            {
              origin,
              name: a.arrive.name,
              words: a.arrive.words,
              keys,
              holdDoor: true,
            },
            restored,
          )),
        signal: AbortSignal.timeout(60_000),
        patienceMs: a.arrive.patienceMs ?? 0,
        retryMs: 1,
        // When each step began, for the admission's timeline.
        onStep: (step) =>
          window.steps.push([step, Math.round(performance.now())]),
      })
      .then(() => (window.entry = "admitted"))
      .catch((error) => {
        window.entryDetail =
          String(error?.stack ?? error) +
          [error?.cause, error?.cause?.cause, error?.cause?.cause?.cause]
            .filter(Boolean)
            .map((cause) => "\ncause: " + String(cause?.stack ?? cause))
            .join("");
        return (window.entryError = String(error?.name ?? error));
      });
    return null;
  }
  if (a.link) {
    // An arrival by invitation link: its private introduction first, then
    // the link's door (roomEntry.ts).
    void api
      .joinByLink({
        entry: api.readGroupEntry(a.link.hash),
        room: async (restored) =>
          (window.room = await open(a.link.groupId, undefined, restored)),
        seat: window.seat,
        instances: a.door?.instances ?? [],
        lookup: false,
        privateMs: a.link.privateMs,
        patienceMs: a.link.patienceMs ?? 60_000,
        signal: AbortSignal.timeout(120_000),
        onStep: (step, report) =>
          window.steps.push([step, Math.round(performance.now()), report]),
      })
      .then((joined) => {
        window.path = joined.path;
        window.entry = "admitted";
      })
      .catch((error) => {
        window.entryDetail =
          String(error?.stack ?? error) +
          [error?.cause, error?.cause?.cause, error?.cause?.cause?.cause]
            .filter(Boolean)
            .map((cause) => "\ncause: " + String(cause?.stack ?? cause))
            .join("");
        return (window.entryError = String(error?.name ?? error));
      });
    return null;
  }
  window.room = await open(
    a.groupId,
    undefined,
    a.founder ? undefined : await window.seat.own(),
  );
  return window.room.contact;
  function options(groupId, entered, restored) {
    return {
      groupId,
      ...(restored && { restored }),
      ...(window.testTextBoard && { textBoard: window.testTextBoard }),
      ...(window.testTextAlerts && { textAlerts: window.testTextAlerts }),
      ...(a.volunteerTexts && { volunteerTexts: true }),
      ...(a.recovery && { recovery: true }),
      ...(a.recoveryOperators && { recoveryOperators: a.recoveryOperators }),
      ...(a.reload && {
        storage: async (identity, certificate) =>
          (window.vault ??= await api.GroupReload.create(
            identity,
            certificate,
            RELOAD,
          )),
      }),
      ...(a.seatWaitMs && { seatWaitMs: a.seatWaitMs }),
      name: a.name,
      founder: a.founder && !restored,
      allowDirect: a.allowDirect,
      useStun: a.useStun ?? false,
      ...(a.lookupUrls && { confirmLookup: async () => a.lookupUrls }),
      ...(door && {
        door: {
          ...door,
          ...(a.founder && a.door.open && { open: true }),
          ...(entered && { entered }),
        },
      }),
      ...(a.fakeEnvelopes && {
        envelopes: api.fakeGroupEnvelopeModule(api.newFakeStats(), {
          hidden: new Set(),
        }),
      }),
      onState: (state) => {
        if (state.phase !== window.current?.phase)
          window.steps.push([state.phase, Math.round(performance.now())]);
        window.current = state;
        if (a.recovery) window.serveLink?.();
      },
      onMessage: (message) => {
        window.chat.push({ ...message, at: Date.now() });
      },
      onFile: async (from, progress) => {
        if (!progress?.file) return;
        const bytes = await progress.file.arrayBuffer();
        window.files.push({
          from,
          name: progress.filename,
          size: bytes.byteLength,
          sha512: Array.from(
            new Uint8Array(await crypto.subtle.digest("SHA-512", bytes)),
            (b) => b.toString(16).padStart(2, "0"),
          ).join(""),
        });
      },
      onError: (problem) => window.errors.push(problem),
    };
  }
}

/** Cut one link of an open page, once (see `window.installCut`). */
export const cut = (peer, target, kind, proposal) =>
  peer.p.evaluate((cut) => window.installCut(cut), { target, kind, proposal });

/** Call a method of the page's room. */
export const call = (who, method, ...args) =>
  who.p.evaluate(({ method, args }) => window.room[method](...args), {
    method,
    args,
  });

export const state = (who) =>
  who.p.evaluate(() => ({
    phase: window.current?.phase,
    epoch: window.current?.epoch,
    members: window.current?.members.length,
    connected: window.current?.connected.length,
    reachable: window.current?.reachable.length,
    relayed: window.current?.relayed.length,
    canSend: window.current?.canSend,
    errors: window.errors,
  }));

/** The coordinator admits the guest: createInvite, answerInvite,
 * acceptAnswer, each through its own page. */
export async function invite(host, guest) {
  const code = await call(host, "createInvite");
  const reply = await call(guest, "answerInvite", code, host.card);
  await call(host, "acceptAnswer", reply, guest.card);
}

/** Every member holds the whole roster, reaches everyone and can send.
 * `connected` is the least number of direct links each member must hold. */
export async function ready(members, { timeout = 20_000, connected = 1 } = {}) {
  try {
    await Promise.all(
      members.map((m) =>
        m.p.waitForFunction(
          ({ count, connected }) =>
            window.current?.phase === "ready" &&
            window.current.canSend &&
            window.current.members.length === count &&
            window.current.reachable.length === count - 1 &&
            window.current.connected.length >= connected,
          { count: members.length, connected },
          { timeout },
        ),
      ),
    );
  } catch (error) {
    console.error(await Promise.all(members.map(state)));
    throw error;
  }
}

/** Bytes each page has sent so far. */
export const snapshot = (peers) =>
  Promise.all(
    peers.map((peer) => peer.p.evaluate(() => window.wireSnapshot())),
  );

/** What each page sent between two snapshots. `roles` maps a member identity
 * to the name the report uses. */
export function sentBetween(before, after, roles) {
  return after.map((now, i) => {
    const then = before[i];
    const to = {};
    for (const [identity, counter] of Object.entries(now.to)) {
      const sent = counter.sent - (then.to[identity]?.sent ?? 0);
      const frames = counter.frames - (then.to[identity]?.frames ?? 0);
      if (sent || frames) to[roles[identity] ?? identity] = { sent, frames };
    }
    const kinds = {};
    for (const [kind, entry] of Object.entries(now.kinds)) {
      const count = entry.count - (then.kinds[kind]?.count ?? 0);
      const bytes = entry.bytes - (then.kinds[kind]?.bytes ?? 0);
      if (count) kinds[kind] = { count, bytes };
    }
    const refused = {};
    for (const [kind, count] of Object.entries(now.refused))
      if (count - (then.refused[kind] ?? 0))
        refused[kind] = count - (then.refused[kind] ?? 0);
    return {
      sent: now.sent - then.sent,
      frames: now.frames - then.frames,
      to,
      kinds,
      ...(Object.keys(refused).length && { refused }),
    };
  });
}

/**
 * A STUN server on a port of its own, so requests count per page: it answers
 * every Binding request with the sender's address, after `delayMs` when a
 * test wants a slow lookup. `hostname` 127.0.0.1; pages reach a second
 * operator's servers as `localhost`, so the two operators have different
 * hosts on one machine.
 */
export async function stunServer(delayMs = 0) {
  const counts = { requests: 0 };
  const socket = await Bun.udpSocket({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      data(sock, buf, port, address) {
        if (
          buf.length < 20 ||
          buf.readUInt16BE(0) !== 0x0001 ||
          buf.readUInt32BE(4) !== 0x2112a442
        )
          return;
        counts.requests++;
        const attr = Buffer.alloc(12);
        attr.writeUInt16BE(0x0020, 0);
        attr.writeUInt16BE(8, 2);
        attr.writeUInt8(1, 5);
        attr.writeUInt16BE(port ^ 0x2112, 6);
        const ip = address.split(".").map(Number);
        [0x21, 0x12, 0xa4, 0x42].forEach((x, i) =>
          attr.writeUInt8((ip[i] ?? 0) ^ x, 8 + i),
        );
        const head = Buffer.alloc(20);
        head.writeUInt16BE(0x0101, 0);
        head.writeUInt16BE(attr.length, 2);
        buf.copy(head, 4, 4, 20);
        const answer = Buffer.concat([head, attr]);
        const reply = () => {
          try {
            sock.send(answer, port, address);
          } catch {
            /* The test ended and closed the server before a late answer. */
          }
        };
        if (delayMs) setTimeout(reply, delayMs);
        else reply();
      },
    },
  });
  if (socket.port <= 5000) {
    socket.close();
    throw new Error("A STUN server must listen above port 5000.");
  }
  return { port: socket.port, counts, close: () => socket.close() };
}
