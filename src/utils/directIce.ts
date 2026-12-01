/** A STUN binding discovers a reachable address. TURN creates a data relay. */
export function directIceConfiguration(
  config: RTCConfiguration,
): RTCConfiguration {
  if (config.iceTransportPolicy === "relay")
    throw new Error(
      "Direct connections require permission to share peer addresses.",
    );
  const iceServers: RTCIceServer[] = [];
  for (const server of config.iceServers ?? []) {
    const urls = (Array.isArray(server.urls) ? server.urls : [server.urls])
      .map((url) => url.trim())
      .filter((url) => /^stuns?:[^\s]+$/i.test(url));
    if (urls.length) iceServers.push({ urls });
  }
  return { ...config, iceServers };
}

/** Handles an individual trickled candidate and complete, signed SDP. */
export function hasRelayCandidate(value: string): boolean {
  return /^(?:a=)?candidate:[^\r\n]*[ \t]typ[ \t]+relay(?:[ \t\r]|$)/im.test(
    value,
  );
}
