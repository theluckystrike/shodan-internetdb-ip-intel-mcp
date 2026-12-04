import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditIpOpenPorts,
  batchLookupIps,
  checkIpVulnerabilities,
  InputError,
  lookupIpIntel,
  normalizeIpv4,
  resolveAndAuditHost,
} from '../dist/core.js';
import { createServer, TOOL_INFO } from '../dist/tools.js';

const MOCK_DB = {
  'https://internetdb.shodan.io/8.8.8.8': JSON.stringify({
    ip: '8.8.8.8',
    ports: [53, 443],
    cpes: ['cpe:/a:google:dns'],
    hostnames: ['dns.google'],
    tags: ['cloud'],
    vulns: [],
  }),
  'https://internetdb.shodan.io/198.51.100.10': JSON.stringify({
    ip: '198.51.100.10',
    ports: [22, 80, 3389, 6379],
    cpes: ['cpe:/a:openbsd:openssh:8.2'],
    hostnames: ['edge.example.net'],
    tags: ['self-signed'],
    vulns: ['CVE-2021-44228', 'CVE-2023-38408', 'CVE-2024-6387'],
  }),
  'https://dns.google/resolve?name=dns.google&type=A': JSON.stringify({
    Status: 0,
    Answer: [{ name: 'dns.google.', type: 1, TTL: 300, data: '8.8.8.8' }],
  }),
};

const mockFetch = async (url) => {
  if (url.endsWith('/203.0.113.99')) throw new Error('HTTP 404');
  if (MOCK_DB[url]) return MOCK_DB[url];
  throw new Error(`Unexpected mock URL: ${url}`);
};

test('normalizeIpv4 validates public IPv4 and rejects private ranges', () => {
  assert.equal(normalizeIpv4(' 8.8.8.8 '), '8.8.8.8');
  assert.throws(() => normalizeIpv4('10.0.0.1'), InputError);
  assert.throws(() => normalizeIpv4('192.168.1.5'), InputError);
  assert.throws(() => normalizeIpv4('999.1.1.1'), InputError);
});

test('lookupIpIntel returns ports, hostnames, and tags', async () => {
  const res = await lookupIpIntel(mockFetch, { ip: '8.8.8.8' });
  assert.equal(res.found, true);
  assert.deepEqual(res.ports, [53, 443]);
  assert.deepEqual(res.hostnames, ['dns.google']);
});

test('lookupIpIntel handles HTTP 404 gracefully', async () => {
  const res = await lookupIpIntel(mockFetch, { ip: '203.0.113.99' });
  assert.equal(res.found, false);
  assert.deepEqual(res.ports, []);
});

test('checkIpVulnerabilities classifies risk and builds NVD links', async () => {
  const res = await checkIpVulnerabilities(mockFetch, { ip: '198.51.100.10' });
  assert.equal(res.cve_count, 3);
  assert.equal(res.risk_level, 'high');
  assert.match(res.cves[0].nvd_url, /nvd\.nist\.gov/);
});

test('auditIpOpenPorts highlights high-risk service ports', async () => {
  const res = await auditIpOpenPorts(mockFetch, { ip: '198.51.100.10' });
  assert.equal(res.port_count, 4);
  assert.deepEqual(res.high_risk_ports, [3389, 6379]);
});

test('batchLookupIps aggregates multiple IPv4 records', async () => {
  const res = await batchLookupIps(mockFetch, { ips: ['8.8.8.8', '198.51.100.10'] });
  assert.equal(res.queried_count, 2);
  assert.equal(res.hosts_with_vulns, 1);
  assert.equal(res.total_open_ports, 6);
});

test('resolveAndAuditHost resolves domain and queries InternetDB', async () => {
  const res = await resolveAndAuditHost(mockFetch, { domain: 'dns.google' });
  assert.deepEqual(res.resolved_ips, ['8.8.8.8']);
  assert.equal(res.hosts.length, 1);
  assert.deepEqual(res.hosts[0].ports, [53, 443]);
});

test('createServer registers 5 tools', () => {
  const server = createServer(mockFetch);
  assert.ok(server);
  assert.equal(TOOL_INFO.length, 5);
});
