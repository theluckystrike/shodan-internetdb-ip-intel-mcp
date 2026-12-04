import type { FetchText } from './types.js';

export const REPO = 'shodan-internetdb-ip-intel-mcp';
export const BUNDLE_URL = `https://mcp.zovo.one/buy/bundle?src=gh.${REPO}`;
export const CHECK_URL = 'https://www.mcpstamp.com/check/';
export const SERVICES_URL = 'https://www.mcpstamp.com/services/#audit';
export const FREE_SERVERS_URL = 'https://www.mcpstamp.com/free-servers/';

export class InputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InputError';
  }
}

export interface InternetDbRecord {
  ip: string;
  found: boolean;
  ports: number[];
  cpes: string[];
  hostnames: string[];
  tags: string[];
  vulns: string[];
}

const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DOMAIN_RE = /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

const PORT_CATALOG: Record<number, { service: string; risk: 'high' | 'medium' | 'low' }> = {
  21: { service: 'FTP', risk: 'high' },
  22: { service: 'SSH', risk: 'medium' },
  23: { service: 'Telnet', risk: 'high' },
  25: { service: 'SMTP', risk: 'medium' },
  53: { service: 'DNS', risk: 'low' },
  80: { service: 'HTTP', risk: 'low' },
  110: { service: 'POP3', risk: 'medium' },
  143: { service: 'IMAP', risk: 'medium' },
  389: { service: 'LDAP', risk: 'high' },
  443: { service: 'HTTPS', risk: 'low' },
  445: { service: 'SMB', risk: 'high' },
  1433: { service: 'MSSQL', risk: 'high' },
  1521: { service: 'Oracle DB', risk: 'high' },
  2375: { service: 'Docker (unencrypted)', risk: 'high' },
  3306: { service: 'MySQL', risk: 'high' },
  3389: { service: 'RDP', risk: 'high' },
  5432: { service: 'PostgreSQL', risk: 'high' },
  5900: { service: 'VNC', risk: 'high' },
  6379: { service: 'Redis', risk: 'high' },
  8080: { service: 'HTTP-Alt', risk: 'medium' },
  8443: { service: 'HTTPS-Alt', risk: 'low' },
  9200: { service: 'Elasticsearch', risk: 'high' },
  27017: { service: 'MongoDB', risk: 'high' },
};

export function normalizeIpv4(raw: string): string {
  const ip = String(raw ?? '').trim();
  if (!IPV4_RE.test(ip)) {
    throw new InputError(`Invalid IPv4 address "${ip}". Provide a valid dotted-quad IPv4 such as "8.8.8.8".`);
  }
  const parts = ip.split('.').map(Number);
  if (
    parts[0] === 10 ||
    parts[0] === 127 ||
    parts[0] === 0 ||
    (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
    (parts[0] === 192 && parts[1] === 168) ||
    (parts[0] === 169 && parts[1] === 254)
  ) {
    throw new InputError(`Private or reserved IPv4 "${ip}" is not indexed by Shodan InternetDB.`);
  }
  return ip;
}

export function normalizeDomain(raw: string): string {
  const d = String(raw ?? '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/\.$/, '');
  if (!DOMAIN_RE.test(d)) {
    throw new InputError(`Invalid hostname "${raw}". Provide a domain such as "cloudflare.com".`);
  }
  return d;
}

export async function fetchInternetDb(fetchText: FetchText, ip: string): Promise<InternetDbRecord> {
  const url = `https://internetdb.shodan.io/${encodeURIComponent(ip)}`;
  try {
    const raw = await fetchText(url, { cacheTtl: 300 });
    const data = JSON.parse(raw) as Partial<InternetDbRecord>;
    return {
      ip: data.ip ?? ip,
      found: true,
      ports: Array.isArray(data.ports) ? [...data.ports].sort((a, b) => a - b) : [],
      cpes: Array.isArray(data.cpes) ? data.cpes : [],
      hostnames: Array.isArray(data.hostnames) ? data.hostnames : [],
      tags: Array.isArray(data.tags) ? data.tags : [],
      vulns: Array.isArray(data.vulns) ? data.vulns : [],
    };
  } catch (e) {
    const msg = (e as Error).message;
    if (/HTTP 404/.test(msg)) {
      return { ip, found: false, ports: [], cpes: [], hostnames: [], tags: [], vulns: [] };
    }
    throw e;
  }
}

export async function lookupIpIntel(fetchText: FetchText, args: { ip: string }) {
  const ip = normalizeIpv4(args.ip);
  const rec = await fetchInternetDb(fetchText, ip);
  const summary = rec.found
    ? `Shodan InternetDB for ${ip}: ${rec.ports.length} open port(s), ${rec.vulns.length} CVE(s), ${rec.cpes.length} CPE(s), ${rec.hostnames.length} hostname(s).`
    : `No Shodan InternetDB record found for ${ip}.`;
  return {
    summary,
    source: 'https://internetdb.shodan.io/',
    ...rec,
  };
}

export async function checkIpVulnerabilities(fetchText: FetchText, args: { ip: string }) {
  const ip = normalizeIpv4(args.ip);
  const rec = await fetchInternetDb(fetchText, ip);
  const cves = [...rec.vulns].sort().reverse().map((id) => ({
    cve_id: id,
    nvd_url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`,
    mitre_url: `https://cveawg.mitre.org/api/cve/${encodeURIComponent(id)}`,
  }));
  const risk_level =
    cves.length >= 10 ? 'critical' : cves.length >= 3 ? 'high' : cves.length >= 1 ? 'medium' : 'none_observed';
  const summary = rec.found
    ? `${ip} has ${cves.length} InternetDB-observed CVE(s) across ${rec.cpes.length} CPE fingerprint(s) (risk: ${risk_level}).`
    : `No InternetDB vulnerability data available for ${ip}.`;
  return {
    summary,
    ip,
    found: rec.found,
    risk_level,
    cve_count: cves.length,
    cves,
    cpes: rec.cpes,
    tags: rec.tags,
  };
}

export async function auditIpOpenPorts(fetchText: FetchText, args: { ip: string }) {
  const ip = normalizeIpv4(args.ip);
  const rec = await fetchInternetDb(fetchText, ip);
  const services = rec.ports.map((port) => {
    const known = PORT_CATALOG[port];
    return {
      port,
      service: known?.service ?? 'Unknown/Custom',
      exposure_risk: known?.risk ?? 'medium',
    };
  });
  const high_risk_ports = services.filter((s) => s.exposure_risk === 'high').map((s) => s.port);
  const summary = rec.found
    ? `${ip} exposes ${services.length} open port(s) (${high_risk_ports.length} high-risk service port(s)).`
    : `No open ports observed in Shodan InternetDB for ${ip}.`;
  return {
    summary,
    ip,
    found: rec.found,
    port_count: services.length,
    high_risk_ports,
    services,
    hostnames: rec.hostnames,
    tags: rec.tags,
  };
}

export async function batchLookupIps(fetchText: FetchText, args: { ips: string[] }) {
  if (!Array.isArray(args.ips) || args.ips.length === 0) {
    throw new InputError('Provide at least 1 public IPv4 address.');
  }
  if (args.ips.length > 10) {
    throw new InputError('Maximum 10 IPv4 addresses per batch request.');
  }
  const uniqueIps = Array.from(new Set(args.ips.map(normalizeIpv4)));
  const results = await Promise.all(uniqueIps.map((ip) => fetchInternetDb(fetchText, ip)));
  const withVulns = results.filter((r) => r.vulns.length > 0).length;
  const totalPorts = results.reduce((sum, r) => sum + r.ports.length, 0);
  const summary = `Batch InternetDB audit for ${results.length} IP(s): ${totalPorts} total open port(s), ${withVulns} host(s) with observed CVEs.`;
  return {
    summary,
    queried_count: results.length,
    hosts_with_vulns: withVulns,
    total_open_ports: totalPorts,
    results,
  };
}

export async function resolveAndAuditHost(fetchText: FetchText, args: { domain: string }) {
  const domain = normalizeDomain(args.domain);
  const dohUrl = `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`;
  const dohRaw = await fetchText(dohUrl, { accept: 'application/dns-json, application/json', cacheTtl: 120 });
  const doh = JSON.parse(dohRaw) as { Answer?: Array<{ type: number; data: string }> };
  const ipv4s = Array.from(
    new Set(
      (doh.Answer ?? [])
        .filter((a) => a.type === 1 && IPV4_RE.test(a.data))
        .map((a) => a.data)
    )
  ).slice(0, 5);

  if (ipv4s.length === 0) {
    return {
      summary: `No public IPv4 A records resolved for ${domain}.`,
      domain,
      resolved_ips: [],
      hosts: [],
    };
  }

  const hosts = await Promise.all(ipv4s.map((ip) => fetchInternetDb(fetchText, ip)));
  const totalVulns = hosts.reduce((acc, h) => acc + h.vulns.length, 0);
  const totalPorts = hosts.reduce((acc, h) => acc + h.ports.length, 0);
  const summary = `Resolved ${domain} to ${ipv4s.length} IPv4(s): ${totalPorts} open port(s) and ${totalVulns} observed CVE(s) in Shodan InternetDB.`;
  return {
    summary,
    domain,
    resolved_ips: ipv4s,
    hosts,
  };
}
