import dns from "node:dns/promises";
import { isIP } from "node:net";
import type {
  ActiveNetworkBackend,
  NetworkBackend,
  NetworkConfig,
  NetworkDnsConfig,
  NetworkRule,
} from "@sandbox/shared";

export interface NetworkIdentity {
  ipWithPrefix: string;
  ip: string;
  gateway: string;
  mac: string;
  ipv6WithPrefix?: string;
  ipv6?: string;
  gateway6?: string;
}

export interface ParsedProxy {
  scheme: string;
  kind: "http" | "socks5";
  host: string;
  port: number;
  username?: string;
  password?: string;
  raw: string;
}

export interface ResolvedProxy {
  parsed: ParsedProxy;
  /** IPv4/IPv6 address the sandbox netns should use to reach the proxy */
  connectHost: string;
  /** Proxy URL with host rewritten for the sandbox environment */
  envUrl: string;
}

export interface NftProxyInfo {
  connectHost: string;
  port: number;
  kind: "http" | "socks5";
}

function hashName(text: string): number {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h >>> 0;
}

export function boxHashHex(name: string): string {
  return hashName(name).toString(16).padStart(8, "0");
}

function ipv4ToInt(ip: string): number {
  return ip.split(".").reduce((acc, part) => ((acc << 8) | (Number(part) & 255)) >>> 0, 0) >>> 0;
}

function intToIpv4(value: number): string {
  return [24, 16, 8, 0].map((shift) => (value >>> shift) & 255).join(".");
}

function parseStaticIp(input: string): { ipWithPrefix: string; ip: string; prefix: number; gateway: string } {
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/.exec(input.trim());
  if (!match || isIP(match[1]) !== 4) throw new Error(`Invalid static IPv4 address: ${input}`);
  const ip = match[1];
  const prefix = match[2] !== undefined ? Number(match[2]) : 24;
  if (prefix < 8 || prefix > 30) throw new Error(`Invalid static IPv4 prefix: /${prefix} (use /8../30)`);
  const addr = ipv4ToInt(ip);
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  const network = (addr & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  if (addr === network || addr === broadcast) throw new Error(`Static IP ${ip}/${prefix} is a network/broadcast address`);
  let gw = (network + 1) >>> 0;
  if (gw === addr) gw = (network + 2) >>> 0;
  if (gw === broadcast) throw new Error(`Static IP prefix /${prefix} is too small for a gateway`);
  return { ipWithPrefix: `${ip}/${prefix}`, ip, prefix, gateway: intToIpv4(gw) };
}

export function ipv4PrefixOf(cidr: string): number {
  const slash = cidr.indexOf("/");
  if (slash < 0) return 24;
  const n = Number(cidr.slice(slash + 1));
  return Number.isInteger(n) ? n : 24;
}

function validateMac(mac: string): string {
  if (!/^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(mac.trim())) throw new Error(`Invalid MAC address: ${mac}`);
  return mac.trim().toLowerCase();
}

export function parseProxyUrl(input: string): ParsedProxy {
  const raw = input.trim();
  if (!raw) throw new Error("Empty proxy URL");
  const withScheme = raw.includes("://") ? raw : `http://${raw}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    throw new Error(`Invalid proxy URL: ${input}`);
  }
  const scheme = url.protocol.replace(/:$/, "").toLowerCase();
  let kind: "http" | "socks5";
  if (scheme === "http") kind = "http";
  else if (scheme === "socks5" || scheme === "socks5h") kind = "socks5";
  else throw new Error(`Unsupported proxy scheme "${scheme}:" (use http:// or socks5://)`);
  let host = url.hostname;
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (!host) throw new Error(`Invalid proxy URL: ${input}`);
  const port = url.port ? Number(url.port) : kind === "http" ? 8080 : 1080;
  if (!Number.isInteger(port) || port <= 0 || port > 65535) throw new Error(`Invalid proxy port: ${url.port}`);
  return {
    scheme,
    kind,
    host,
    port,
    username: url.username ? decodeURIComponent(url.username) : undefined,
    password: url.password ? decodeURIComponent(url.password) : undefined,
    raw,
  };
}

export function validateNetworkConfig(network: NetworkConfig, opts: { allowHostTransparent?: boolean } = {}): void {
  if (network.backend !== undefined) {
    const valid: NetworkBackend[] = ["auto", "pasta", "slirp4netns", "veth", "tap"];
    if (!valid.includes(network.backend)) throw new Error(`Invalid network backend: ${network.backend}`);
  }
  if (network.tapBridge !== undefined) {
    if (!/^[a-zA-Z0-9._-]{1,15}$/.test(network.tapBridge)) {
      throw new Error(`Invalid tap bridge name: ${network.tapBridge}`);
    }
  }
  if (network.backend === "tap") {
    if (!network.tapBridge) {
      throw new Error('tap backend requires network.tapBridge (an existing host bridge, e.g. "br0")');
    }
    if (!network.staticIp) {
      throw new Error("tap backend requires network.staticIp (the box gets an address on the bridge subnet)");
    }
  }
  if ((network.proxyMode === "transparent" || network.proxyMode === "both") && !network.proxy) {
    throw new Error(`network.proxyMode="${network.proxyMode}" requires network.proxy`);
  }
  if (
    (network.proxyMode === "transparent" || network.proxyMode === "both") &&
    network.mode !== "managed" &&
    !(opts.allowHostTransparent && network.mode === "host")
  ) {
    throw new Error(`network.proxyMode="${network.proxyMode}" requires network.mode="managed"`);
  }
  if (network.proxy) parseProxyUrl(network.proxy);
  if (network.staticIp) parseStaticIp(network.staticIp);
  if (network.staticMac) validateMac(network.staticMac);
  const seenPorts = new Set<string>();
  for (const p of network.ports) {
    const proto = p.protocol === "udp" ? "udp" : "tcp";
    if (!Number.isInteger(p.host) || p.host <= 0 || p.host > 65535) throw new Error(`Invalid host port: ${p.host}`);
    if (!Number.isInteger(p.guest) || p.guest <= 0 || p.guest > 65535) throw new Error(`Invalid guest port: ${p.guest}`);
    if (p.hostAddress && isIP(p.hostAddress) === 0) throw new Error(`Invalid port bind address: ${p.hostAddress}`);
    const key = `${proto}|${p.hostAddress ?? "127.0.0.1"}|${p.host}`;
    if (seenPorts.has(key)) throw new Error(`Duplicate port forward: ${proto} ${key.split("|").slice(1).join(":")}`);
    seenPorts.add(key);
  }
  for (const rule of network.rules) {
    if (rule.cidr) parseRuleCidr(rule.cidr);
    const proto = rule.protocol ?? "any";
    if (rule.port !== undefined) {
      if (proto === "icmp") throw new Error("Port cannot be used with protocol icmp");
      parsePortSpec(rule.port);
    }
  }
  for (const server of network.dns.servers) parseDnsServer(server);
}

export function deriveNetworkIdentity(
  name: string,
  network: NetworkConfig,
  backend: ActiveNetworkBackend = "pasta",
): NetworkIdentity {
  const h = hashName(name);
  const last = 3 + (h % 250);
  const defaultIp = `10.0.2.${last}/24`;
  const defaultGateway = "10.0.2.1";
  const defaultMac = `02:42:0a:00:02:${last.toString(16).padStart(2, "0")}`;
  const mac = network.staticMac ? validateMac(network.staticMac) : defaultMac;
  if (backend === "slirp4netns") {
    if (network.staticIp) {
      throw new Error("slirp4netns backend does not support staticIp (use pasta or veth)");
    }
    return {
      ipWithPrefix: "10.0.2.100/24",
      ip: "10.0.2.100",
      gateway: "10.0.2.2",
      mac,
    };
  }
  const v6low = ((h % 0xfff0) + 0x10).toString(16);
  const ipv6 = `fd00:2::${v6low}`;
  const ipv6Fields = {
    ipv6WithPrefix: `${ipv6}/64`,
    ipv6,
    gateway6: "fd00:2::1",
  };
  if (network.staticIp) {
    const parsed = parseStaticIp(network.staticIp);
    return {
      ipWithPrefix: parsed.ipWithPrefix,
      ip: parsed.ip,
      gateway: parsed.gateway,
      mac,
      ...ipv6Fields,
    };
  }
  return {
    ipWithPrefix: defaultIp,
    ip: defaultIp.split("/")[0],
    gateway: defaultGateway,
    mac,
    ...ipv6Fields,
  };
}

export async function resolveProxyForNetns(
  network: NetworkConfig,
  identity: NetworkIdentity,
  backend: ActiveNetworkBackend = "pasta",
): Promise<ResolvedProxy | null> {
  if (!network.proxy || network.proxyMode === "off") return null;
  const parsed = parseProxyUrl(network.proxy);
  let connectHost = parsed.host;
  if (connectHost === "localhost" || connectHost === "127.0.0.1") {
    connectHost = identity.gateway;
  } else if (connectHost === "::1") {
    if (!identity.gateway6) {
      throw new Error(`IPv6 loopback proxy requires an IPv6-capable backend (${backend} has no IPv6 gateway)`);
    }
    connectHost = identity.gateway6;
  } else if (isIP(connectHost) === 4) {
    // already IPv4
  } else if (isIP(connectHost) === 6) {
    if (backend === "slirp4netns") {
      throw new Error("slirp4netns backend does not support IPv6 proxy addresses (use pasta or veth)");
    }
  } else {
    try {
      const resolved = await dns.lookup(connectHost, { family: 4 });
      connectHost = resolved.address;
    } catch {
      try {
        const resolved6 = await dns.lookup(connectHost, { family: 6 });
        if (backend === "slirp4netns") {
          throw new Error("slirp4netns backend does not support IPv6 proxy addresses (use pasta or veth)");
        }
        connectHost = resolved6.address;
      } catch (error) {
        if (error instanceof Error && error.message.startsWith("slirp4netns")) throw error;
        throw new Error(`Cannot resolve proxy host "${parsed.host}"`);
      }
    }
  }
  const auth = parsed.username
    ? `${encodeURIComponent(parsed.username)}${parsed.password ? `:${encodeURIComponent(parsed.password)}` : ""}@`
    : "";
  const scheme = parsed.scheme === "socks5h" ? "socks5h" : parsed.scheme;
  const hostPart = connectHost.includes(":") ? `[${connectHost}]` : connectHost;
  const envUrl = `${scheme}://${auth}${hostPart}:${parsed.port}`;
  return { parsed, connectHost, envUrl };
}

function parseRuleCidr(input?: string): { family: 4 | 6; cidr: string } | null {
  const raw = input?.trim();
  if (!raw || raw === "*" || raw.toLowerCase() === "any") return null;
  const [addr, prefixRaw] = raw.split("/");
  const family = isIP(addr);
  if (family !== 4 && family !== 6) throw new Error(`Invalid CIDR/IP: ${input}`);
  if (prefixRaw !== undefined) {
    const prefix = Number(prefixRaw);
    const max = family === 4 ? 32 : 128;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) throw new Error(`Invalid CIDR prefix: ${input}`);
    if (family === 4) {
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      const network = (ipv4ToInt(addr) & mask) >>> 0;
      return { family, cidr: `${intToIpv4(network)}/${prefix}` };
    }
    return { family, cidr: `${addr}/${prefix}` };
  }
  return { family, cidr: `${addr}/${family === 4 ? 32 : 128}` };
}

function parsePortSpec(port: number | string): string {
  const raw = String(port).trim();
  const m = /^(\d+)(?:-(\d+))?$/.exec(raw);
  if (!m) throw new Error(`Invalid port or range: ${port}`);
  const start = Number(m[1]);
  const end = m[2] ? Number(m[2]) : start;
  if (start < 1 || start > 65535 || end < 1 || end > 65535 || end < start) throw new Error(`Invalid port range: ${port}`);
  return start === end ? String(start) : `${start}-${end}`;
}

function parseDnsServer(server: string): { host: string; port: number } {
  const raw = server.trim();
  if (!raw) throw new Error("Empty DNS server");
  if (raw.startsWith("[")) {
    const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(raw);
    if (!m || isIP(m[1]) !== 6) throw new Error(`Invalid DNS server: ${server}`);
    const port = m[2] ? Number(m[2]) : 53;
    if (!Number.isInteger(port) || port <= 0 || port > 65535) throw new Error(`Invalid DNS server port: ${server}`);
    return { host: m[1], port };
  }
  const parts = raw.split(":");
  if (parts.length === 1) {
    if (isIP(raw) === 0) throw new Error(`Invalid DNS server IP: ${server}`);
    return { host: raw, port: 53 };
  }
  if (parts.length === 2) {
    const [host, portRaw] = parts;
    const port = Number(portRaw);
    if (isIP(host) !== 4 || !Number.isInteger(port) || port <= 0 || port > 65535) {
      throw new Error(`Invalid DNS server: ${server}`);
    }
    return { host, port };
  }
  if (isIP(raw) === 6) return { host: raw, port: 53 };
  throw new Error(`Invalid DNS server: ${server}`);
}

export function resolveDnsServers(dnsConfig: NetworkDnsConfig, hostResolvConf: string): Array<{ host: string; port: number }> {
  if (dnsConfig.servers.length > 0) return dnsConfig.servers.map(parseDnsServer);
  const out: Array<{ host: string; port: number }> = [];
  for (const line of hostResolvConf.split("\n")) {
    const m = /^\s*nameserver\s+(\S+)/.exec(line);
    if (!m) continue;
    try {
      out.push(parseDnsServer(m[1]));
    } catch {
      /* ignore malformed entries */
    }
  }
  return out.length > 0 ? out : [{ host: "1.1.1.1", port: 53 }, { host: "8.8.8.8", port: 53 }];
}

function nftComment(text: string): string {
  const clean = text.replace(/["\\\r\n]/g, " ").trim();
  return clean ? ` comment "${clean.slice(0, 100)}"` : "";
}

function nftFilterMatch(rule: NetworkRule): string[] {
  const parts: string[] = [];
  const cidr = parseRuleCidr(rule.cidr);
  if (cidr) parts.push(`${cidr.family === 6 ? "ip6" : "ip"} daddr ${cidr.cidr}`);
  const proto = rule.protocol ?? "any";
  if (proto === "tcp") {
    if (rule.port !== undefined) parts.push(`tcp dport ${parsePortSpec(rule.port)}`);
    else parts.push("meta l4proto tcp");
  } else if (proto === "udp") {
    if (rule.port !== undefined) parts.push(`udp dport ${parsePortSpec(rule.port)}`);
    else parts.push("meta l4proto udp");
  } else if (proto === "icmp") {
    parts.push("meta l4proto icmp");
  } else if (rule.port !== undefined) {
    parts.push(`th dport ${parsePortSpec(rule.port)}`);
  }
  return parts;
}

function nftNatMatch(rule: NetworkRule, family: 4 | 6, l4: "tcp" | "udp"): string[] | null {
  const proto = rule.protocol ?? "any";
  if (proto !== "any" && proto !== l4) return null;
  const parts: string[] = [];
  const cidr = parseRuleCidr(rule.cidr);
  if (cidr) {
    if (cidr.family !== family) return null;
    parts.push(`${family === 6 ? "ip6" : "ip"} daddr ${cidr.cidr}`);
  }
  if (rule.port !== undefined) parts.push(`${l4} dport ${parsePortSpec(rule.port)}`);
  return parts;
}

export const SANDBOX_DNS_PORT = 15353;
export const SANDBOX_TRANS_TCP_PORT = 9040;

export interface NftBuildOptions {
  transparentPort?: number;
  /** Transparent TLS/HTTP interception listener (port 80/443 redirect) */
  tlsPort?: number;
  /** Drop outbound UDP/443 (QUIC) so clients fall back to TCP/TLS */
  blockQuic?: boolean;
  /** Queue outbound UDP to NFQUEUE 0 for SOCKS5 UDP ASSOCIATE */
  udpQueue?: boolean;
  ipv6?: boolean;
  /** Clamp TCP MSS in SYN packets (spoofing.tcp.mss) */
  tcpMss?: number;
  /** Redirect port 53 to SANDBOX_DNS_PORT (default true; false for guest-side DNS proxy) */
  dnsRedirect?: boolean;
  /** Destination ports redirected to tlsPort (default "{ 80, 443 }") */
  tlsPorts?: string;
  /** Default-deny egress/ingress policy (default true; false keeps accept + only marks/blockQuic) */
  defaultDeny?: boolean;
  /** Extra output-chain accept rules (e.g. the per-box PulseAudio TCP bridge at 10.0.2.2) */
  extraAllow?: Array<{ proto: "tcp" | "udp"; host: string; port: number; comment?: string }>;
}

function buildNatTable(
  family: 4 | 6,
  network: NetworkConfig,
  proxy: NftProxyInfo | null,
  opts: NftBuildOptions,
): string[] {
  const lines: string[] = [];
  const proxyFamily = proxy ? (isIP(proxy.connectHost) === 6 ? 6 : 4) : null;
  const transparentPort = opts.transparentPort;
  lines.push(family === 4 ? "table ip sandbox_nat {" : "table ip6 sandbox_nat6 {");
  lines.push("  chain output {");
  lines.push("    type nat hook output priority dstnat; policy accept;");
  lines.push("    meta mark 0x3 return");
  if (opts.dnsRedirect !== false) {
    lines.push(`    udp dport 53 meta mark set 0x2 redirect to :${SANDBOX_DNS_PORT}`);
    lines.push(`    tcp dport 53 meta mark set 0x2 redirect to :${SANDBOX_DNS_PORT}`);
  }
  const loopback = family === 4 ? "127.0.0.0/8" : "::1/128";
  const addrKw = family === 4 ? "ip" : "ip6";
  const tlsPort = opts.tlsPort;
  if ((transparentPort && proxy) || tlsPort) {
    lines.push(`    ${addrKw} daddr ${loopback} return`);
    if (transparentPort && proxy && proxyFamily === family) {
      lines.push(`    ${addrKw} daddr ${proxy.connectHost} tcp dport ${proxy.port} return`);
    }
    if (tlsPort) {
      lines.push(`    tcp dport ${opts.tlsPorts ?? "{ 80, 443 }"} meta mark set 0x1 redirect to :${tlsPort}`);
    }
    if (transparentPort && proxy) {
      for (const rule of network.rules) {
        if (rule.action !== "allow") continue;
        const match = nftNatMatch(rule, family, "tcp");
        if (!match) continue;
        lines.push(`    ${match.length > 0 ? `${match.join(" ")} ` : ""}return`);
      }
      lines.push(`    meta mark set 0x1 meta l4proto tcp redirect to :${transparentPort}`);
    }
  }
  lines.push("  }");
  lines.push("}");
  return lines;
}

function buildUdpQueueTable(family: 4 | 6, network: NetworkConfig): string[] {
  const lines: string[] = [];
  const addrKw = family === 4 ? "ip" : "ip6";
  const loopback = family === 4 ? "127.0.0.0/8" : "::1/128";
  lines.push(family === 4 ? "table ip sandbox_udp {" : "table ip6 sandbox_udp6 {");
  lines.push("  chain output {");
  lines.push("    type filter hook output priority raw; policy accept;");
  lines.push("    meta mark 0x3 return");
  lines.push("    udp dport 53 return");
  lines.push("    udp sport 15353 return");
  lines.push(`    ${addrKw} daddr ${loopback} return`);
  // All other outbound UDP is queued: sandbox-transproxy checks the allow/deny
  // rules and relays allowed flows via SOCKS5 UDP ASSOCIATE (or drops them).
  lines.push("    meta l4proto udp queue num 0");
  lines.push("  }");
  lines.push("}");
  return lines;
}

export function buildNftRuleset(
  network: NetworkConfig,
  identity: NetworkIdentity,
  proxy: NftProxyInfo | null,
  opts: NftBuildOptions = {},
): string {
  void identity;
  const transparentPort = opts.transparentPort;
  const udpQueue = opts.udpQueue ?? false;
  const ipv6 = opts.ipv6 ?? false;
  const lines: string[] = [];
  lines.push("table inet sandbox {");
  lines.push("  chain input {");
  const inputPolicy = network.incoming === "allow" ? "accept" : "drop";
  lines.push(`    type filter hook input priority filter; policy ${inputPolicy};`);
  lines.push('    iif "lo" accept');
  lines.push("    ct state established,related accept");
  if (ipv6) {
    lines.push(`    icmpv6 type { 133, 134, 135, 136 } counter accept${nftComment("ipv6 ndp")}`);
  }
  if (network.incoming !== "allow") {
    for (const p of network.ports) {
      const proto = p.protocol === "udp" ? "udp" : "tcp";
      lines.push(
        `    ${proto} dport ${p.guest} counter accept${nftComment(`port forward ${p.host}->${p.guest}`)}`,
      );
    }
    lines.push(`    counter drop${nftComment("incoming default deny")}`);
  }
  lines.push("  }");
  lines.push("  chain output {");
  const defaultDeny = opts.defaultDeny !== false;
  lines.push(`    type filter hook output priority filter; policy ${defaultDeny ? "drop" : "accept"};`);
  lines.push('    oif "lo" accept');
  lines.push("    ct state established,related accept");
  if (ipv6) {
    lines.push(`    icmpv6 type { 133, 134, 135, 136 } counter accept${nftComment("ipv6 ndp")}`);
  }
  if (proxy && network.proxyMode !== "off") {
    const family = isIP(proxy.connectHost) === 6 ? "ip6" : "ip";
    lines.push(
      `    ${family} daddr ${proxy.connectHost} tcp dport ${proxy.port} counter accept${nftComment("proxy endpoint")}`,
    );
  }
  lines.push(`    meta mark 0x1 counter accept${nftComment("transparent proxy")}`);
  lines.push(`    meta mark 0x2 counter accept${nftComment("dns relay")}`);
  lines.push(`    meta mark 0x3 counter accept${nftComment("proxy helper upstream")}`);
  if (opts.blockQuic) {
    lines.push(`    meta l4proto udp th dport 443 counter drop${nftComment("block QUIC for TLS interception")}`);
  }
  for (const allow of opts.extraAllow ?? []) {
    const family = isIP(allow.host) === 6 ? "ip6" : "ip";
    lines.push(
      `    ${family} daddr ${allow.host} ${allow.proto} dport ${allow.port} counter accept${nftComment(allow.comment ?? "extra allow")}`,
    );
  }
  if (defaultDeny) {
    for (const rule of network.rules) {
      const match = nftFilterMatch(rule);
      const verdict = rule.action === "allow" ? "accept" : "drop";
      const prefix = match.length > 0 ? `${match.join(" ")} ` : "";
      lines.push(`    ${prefix}counter ${verdict}${nftComment(rule.comment ?? `${rule.action} rule`)}`);
    }
    lines.push(`    counter drop${nftComment("egress default deny")}`);
  }
  lines.push("  }");
  lines.push("  chain forward {");
  lines.push("    type filter hook forward priority filter; policy drop;");
  lines.push("    counter drop");
  lines.push("  }");
  lines.push("}");
  lines.push(...buildNatTable(4, network, proxy, { transparentPort, tlsPort: opts.tlsPort }));
  if (ipv6) {
    lines.push(...buildNatTable(6, network, proxy, { transparentPort, tlsPort: opts.tlsPort }));
  }
  if (udpQueue) {
    lines.push(...buildUdpQueueTable(4, network));
    if (ipv6) lines.push(...buildUdpQueueTable(6, network));
  }
  if (opts.tcpMss) {
    const mss = Math.max(536, Math.min(65535, Math.floor(opts.tcpMss)));
    const clamp = (family: "ip" | "ip6") => [
      `table ${family} sandbox_spoof${family === "ip6" ? "6" : ""} {`,
      "  chain postrouting {",
      "    type filter hook postrouting priority mangle; policy accept;",
      `    tcp flags syn tcp option maxseg size set ${mss}`,
      "  }",
      "}",
    ];
    lines.push(...clamp("ip"));
    if (ipv6) lines.push(...clamp("ip6"));
  }
  return lines.join("\n") + "\n";
}

export function buildPastaArgs(
  network: NetworkConfig,
  identity: NetworkIdentity,
  agentCommand: string[],
  opts: { ipv6?: boolean } = {},
): string[] {
  const args: string[] = [
    "--config-net",
    "--quiet",
    "--no-pidns",
    "-a",
    identity.ipWithPrefix,
    "-g",
    identity.gateway,
  ];
  if (opts.ipv6 && identity.ipv6WithPrefix && identity.gateway6) {
    args.push("-a", identity.ipv6WithPrefix, "-g", identity.gateway6);
  }
  args.push(
    "--ns-mac-addr",
    identity.mac,
    "--tcp-ports",
    "none",
    "--udp-ports",
    "none",
  );
  for (const p of network.ports) {
    const addr = p.hostAddress ?? "127.0.0.1";
    const formattedAddr = addr.includes(":") && !addr.startsWith("[") ? `[${addr}]` : addr;
    args.push(p.protocol === "udp" ? "--udp-ports" : "--tcp-ports", `${formattedAddr}/${p.host}:${p.guest}`);
  }
  args.push("--", ...agentCommand);
  return args;
}

export function buildSlirpArgs(identity: NetworkIdentity, agentPid: number, apiSocket: string): string[] {
  return [
    "--configure",
    "--mtu=65520",
    "--api-socket",
    apiSocket,
    "--macaddress",
    identity.mac,
    String(agentPid),
    "tap0",
  ];
}

export function resolvConfContent(): string {
  return "nameserver 127.0.0.1\noptions edns0 trust-ad\n";
}
