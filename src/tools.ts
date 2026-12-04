import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
  auditIpOpenPorts,
  batchLookupIps,
  checkIpVulnerabilities,
  InputError,
  lookupIpIntel,
  REPO,
  resolveAndAuditHost,
} from './core.js';
import type { FetchText } from './types.js';

export const VERSION = '1.0.1';

export const META = {
  alias: 'shodan-internetdb-ip-intel',
  metaDescription:
    'Zero-key Shodan InternetDB IP intelligence MCP server for open ports, CVEs, CPEs, reverse hostnames, and infrastructure tags on any IPv4.',
  intro:
    'Live Shodan InternetDB IP intelligence for open ports, CVE exposures, CPE software fingerprints, hostnames, and batch attack-surface auditing.',
};

export const TOOL_INFO = [
  {
    name: 'lookup_ip_intel',
    blurb: 'Query Shodan InternetDB for open ports, CVEs, CPEs, hostnames, and tags on any public IPv4 address.',
  },
  {
    name: 'check_ip_vulnerabilities',
    blurb: 'Audit CVE exposures and CPE fingerprints for an IPv4 address with risk classification and NVD links.',
  },
  {
    name: 'audit_ip_open_ports',
    blurb: 'Classify open ports on an IPv4 address into known services and flag high-risk exposed ports.',
  },
  {
    name: 'batch_lookup_ips',
    blurb: 'Query up to 10 public IPv4 addresses in parallel against Shodan InternetDB.',
  },
  {
    name: 'resolve_and_audit_host',
    blurb: 'Resolve a domain to IPv4 via DNS-over-HTTPS and inspect its Shodan InternetDB attack surface.',
  },
];

const RO = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;

function ok(data: Record<string, unknown> & { summary: string }) {
  return {
    content: [{ type: 'text' as const, text: `${data.summary}\n\n${JSON.stringify(data, null, 2)}` }],
    structuredContent: data,
  };
}

function fail(e: unknown) {
  const msg = e instanceof Error ? e.message : String(e);
  return {
    isError: true,
    content: [{ type: 'text' as const, text: `${e instanceof InputError ? 'Error' : 'Upstream Shodan InternetDB error'}: ${msg}` }],
  };
}

const wrap = <A>(fn: (a: A) => Promise<Record<string, unknown> & { summary: string }>) => async (a: A) => {
  try {
    return ok(await fn(a));
  } catch (e) {
    return fail(e);
  }
};

export function createServer(fetchText: FetchText): McpServer {
  const server = new McpServer({ name: REPO, version: VERSION });

  server.registerTool(
    'lookup_ip_intel',
    {
      title: 'Look up Shodan InternetDB IP intelligence',
      description:
        'Query Shodan InternetDB for any public IPv4 address to retrieve open ports, CVE identifiers, CPE software fingerprints, reverse hostnames, and tags.',
      inputSchema: {
        ip: z.string().min(7).describe('Public IPv4 address (e.g. "8.8.8.8", "1.1.1.1").'),
      },
      annotations: { title: 'Look up Shodan InternetDB IP intelligence', ...RO },
    },
    wrap((a: any) => lookupIpIntel(fetchText, a))
  );

  server.registerTool(
    'check_ip_vulnerabilities',
    {
      title: 'Check IPv4 CVEs and CPE fingerprints',
      description:
        'Inspect Shodan InternetDB CVE exposures and CPE software fingerprints for a public IPv4 address with risk level classification and NVD links.',
      inputSchema: {
        ip: z.string().min(7).describe('Public IPv4 address to check for observed CVEs.'),
      },
      annotations: { title: 'Check IPv4 CVEs and CPE fingerprints', ...RO },
    },
    wrap((a: any) => checkIpVulnerabilities(fetchText, a))
  );

  server.registerTool(
    'audit_ip_open_ports',
    {
      title: 'Audit open ports and exposed services',
      description:
        'Retrieve open ports from Shodan InternetDB for an IPv4 address, map them to common network services, and highlight high-risk exposures like RDP, SMB, Redis, or databases.',
      inputSchema: {
        ip: z.string().min(7).describe('Public IPv4 address to audit open ports.'),
      },
      annotations: { title: 'Audit open ports and exposed services', ...RO },
    },
    wrap((a: any) => auditIpOpenPorts(fetchText, a))
  );

  server.registerTool(
    'batch_lookup_ips',
    {
      title: 'Batch look up up to 10 IPv4 addresses',
      description:
        'Query up to 10 public IPv4 addresses in parallel against Shodan InternetDB for fast SOC triage and external attack-surface inventory.',
      inputSchema: {
        ips: z.array(z.string().min(7)).min(1).max(10).describe('List of 1 to 10 public IPv4 addresses.'),
      },
      annotations: { title: 'Batch look up up to 10 IPv4 addresses', ...RO },
    },
    wrap((a: any) => batchLookupIps(fetchText, a))
  );

  server.registerTool(
    'resolve_and_audit_host',
    {
      title: 'Resolve domain to IPv4 and audit InternetDB',
      description:
        'Resolve a hostname or domain to its public IPv4 A records via Google DoH and audit each IP against Shodan InternetDB for open ports, CVEs, and tags.',
      inputSchema: {
        domain: z.string().min(3).describe('Hostname or domain (e.g. "cloudflare.com").'),
      },
      annotations: { title: 'Resolve domain to IPv4 and audit InternetDB', ...RO },
    },
    wrap((a: any) => resolveAndAuditHost(fetchText, a))
  );

  return server;
}
