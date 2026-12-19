import dns from "node:dns/promises";
import { isIP } from "node:net";
import type { NetworkConfig, NetworkDnsConfig, NetworkRule } from "@sandbox/shared";

export interface NetworkIdentity {
  ipWithPrefix: string;
  ip: string;
  gateway: string;
  mac: string;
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
  /** IPv4 address the sandbox netns should use to reach the proxy */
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

export function validateNetworkConfig(network: NetworkConfig): void {
  if ((network.proxyMode === "transparent" || network.proxyMode === "both") && !network.proxy) {
    throw new Error(`network.proxyMode="${network.proxyMode}" requires network.proxy`);
  }
  if ((network.proxyMode === "transparent" || network.proxyMode === "both") && network.mode !== "managed") {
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

export function deriveNetworkIdentity(name: string, network: NetworkConfig): NetworkIdentity {
  const h = hashName(name);
  const last = 3 + (h % 250);
  const defaultIp = `10.0.2.${last}/24`;
  const defaultGateway = "10.0.2.1";
  const defaultMac = `02:42:0a:00:02:${last.toString(16).padStart(2, "0")}`;
  if (network.staticIp) {
    const parsed = parseStaticIp(network.staticIp);
    return {
      ipWithPrefix: parsed.ipWithPrefix,
      ip: parsed.ip,
      gateway: parsed.gateway,
      mac: network.staticMac ? validateMac(network.staticMac) : defaultMac,
    };
  }
  return {
    ipWithPrefix: defaultIp,
    ip: defaultIp.split("/")[0],
    gateway: defaultGateway,
    mac: network.staticMac ? validateMac(network.staticMac) : defaultMac,
  };
}

export async function resolveProxyForNetns(network: NetworkConfig, identity: NetworkIdentity): Promise<ResolvedProxy | null> {
  if (!network.proxy || network.proxyMode === "off") return null;
  const parsed = parseProxyUrl(network.proxy);
  let connectHost = parsed.host;
  if (connectHost === "localhost" || connectHost === "127.0.0.1" || connectHost === "::1") {
    connectHost = identity.gateway;
  } else if (isIP(connectHost) === 4) {
    // already IPv4
  } else if (isIP(connectHost) === 6) {
    throw new Error("Managed network proxy must resolve to an IPv4 address");
  } else {
    try {
      const resolved = await dns.lookup(connectHost, { family: 4 });
      connectHost = resolved.address;
    } catch {
      throw new Error(`Cannot resolve proxy host "${parsed.host}"`);
    }
  }
  const auth = parsed.username
    ? `${encodeURIComponent(parsed.username)}${parsed.password ? `:${encodeURIComponent(parsed.password)}` : ""}@`
    : "";
  const scheme = parsed.scheme === "socks5h" ? "socks5h" : parsed.scheme;
  const envUrl = `${scheme}://${auth}${connectHost}:${parsed.port}`;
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

function nftRuleMatch(rule: NetworkRule, tcpNat = false): string[] {
  const parts: string[] = [];
  const cidr = parseRuleCidr(rule.cidr);
  if (cidr) parts.push(`${cidr.family === 6 ? "ip6" : "ip"} daddr ${cidr.cidr}`);
  const proto = rule.protocol ?? "any";
  if (tcpNat) {
    if (rule.port !== undefined) parts.push(`tcp dport ${parsePortSpec(rule.port)}`);
    return parts;
  }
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

export const SANDBOX_DNS_PORT = 15353;

export function buildNftRuleset(
  network: NetworkConfig,
  identity: NetworkIdentity,
  proxy: NftProxyInfo | null,
  transparentPort?: number,
): string {
  const lines: string[] = [];
  lines.push("table inet sandbox {");
  lines.push("  chain input {");
  const inputPolicy = network.incoming === "allow" ? "accept" : "drop";
  lines.push(`    type filter hook input priority filter; policy ${inputPolicy};`);
  lines.push('    iif "lo" accept');
  lines.push("    ct state established,related accept");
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
  lines.push("    type filter hook output priority filter; policy drop;");
  lines.push('    oif "lo" accept');
  lines.push("    ct state established,related accept");
  if (proxy && network.proxyMode !== "off") {
    lines.push(
      `    ip daddr ${proxy.connectHost} tcp dport ${proxy.port} counter accept${nftComment("proxy endpoint")}`,
    );
  }
  lines.push(`    meta mark 0x1 counter accept${nftComment("transparent proxy")}`);
  lines.push(`    meta mark 0x2 counter accept${nftComment("dns relay")}`);
  for (const rule of network.rules) {
    const match = nftRuleMatch(rule);
    const verdict = rule.action === "allow" ? "accept" : "drop";
    const prefix = match.length > 0 ? `${match.join(" ")} ` : "";
    lines.push(`    ${prefix}counter ${verdict}${nftComment(rule.comment ?? `${rule.action} rule`)}`);
  }
  lines.push(`    counter drop${nftComment("egress default deny")}`);
  lines.push("  }");
  lines.push("  chain forward {");
  lines.push("    type filter hook forward priority filter; policy drop;");
  lines.push("    counter drop");
  lines.push("  }");
  lines.push("}");

  lines.push("table ip sandbox_nat {");
  lines.push("  chain output {");
  lines.push("    type nat hook output priority dstnat; policy accept;");
  lines.push(`    udp dport 53 meta mark set 0x2 redirect to :${SANDBOX_DNS_PORT}`);
  lines.push(`    tcp dport 53 meta mark set 0x2 redirect to :${SANDBOX_DNS_PORT}`);
  if (transparentPort && proxy) {
    lines.push("    ip daddr 127.0.0.0/8 return");
    lines.push(`    ip daddr ${proxy.connectHost} tcp dport ${proxy.port} return`);
    for (const rule of network.rules) {
      if (rule.action !== "allow") continue;
      const proto = rule.protocol ?? "any";
      if (proto === "udp" || proto === "icmp") continue;
      const match = nftRuleMatch(rule, true);
      lines.push(`    ${match.length > 0 ? `${match.join(" ")} ` : ""}return`);
    }
    lines.push(`    meta mark set 0x1 meta l4proto tcp redirect to :${transparentPort}`);
  }
  lines.push("  }");
  lines.push("}");
  return lines.join("\n") + "\n";
}

export function buildPastaArgs(
  network: NetworkConfig,
  identity: NetworkIdentity,
  agentCommand: string[],
): string[] {
  const args: string[] = [
    "--config-net",
    "--quiet",
    "--no-pidns",
    "-a",
    identity.ipWithPrefix,
    "-g",
    identity.gateway,
    "--ns-mac-addr",
    identity.mac,
    "--tcp-ports",
    "none",
    "--udp-ports",
    "none",
  ];
  for (const p of network.ports) {
    const addr = p.hostAddress ?? "127.0.0.1";
    const formattedAddr = addr.includes(":") && !addr.startsWith("[") ? `[${addr}]` : addr;
    args.push(p.protocol === "udp" ? "--udp-ports" : "--tcp-ports", `${formattedAddr}/${p.host}:${p.guest}`);
  }
  args.push("--", ...agentCommand);
  return args;
}

export function resolvConfContent(): string {
  return "nameserver 127.0.0.1\noptions edns0 trust-ad\n";
}
