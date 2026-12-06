/**
 * An IP address in one form, or undefined for anything else (a host name,
 * an mDNS name, a zone): IPv4 dotted decimal; IPv6 as the URL standard
 * serializes it (lowercase, compressed); an IPv4-mapped IPv6 address as its
 * IPv4 address.
 */
export function canonicalIp(value: string): string | undefined {
  const text = value
    .trim()
    .replace(/^\[|\]$/gu, "")
    .toLowerCase();
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/u.test(text)) {
    const parts = text.split(".").map(Number);
    return parts.every((part) => part <= 255) ? parts.join(".") : undefined;
  }
  if (!text.includes(":") || !URL.canParse(`http://[${text}]`)) return;
  const host = new URL(`http://[${text}]`).hostname.slice(1, -1);
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/u.exec(host);
  if (!mapped) return host;
  const [high, low] = [parseInt(mapped[1]!, 16), parseInt(mapped[2]!, 16)];
  return [high >> 8, high & 255, low >> 8, low & 255].join(".");
}
