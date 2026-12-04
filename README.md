# shodan-internetdb-ip-intel-mcp

Zero-key Shodan InternetDB IP intelligence over Model Context Protocol (MCP). Security analysts, SOC teams, and incident responders can query open ports, observed CVEs, CPE software fingerprints, reverse hostnames, and infrastructure tags for any public IPv4 address without an API key or account. It connects directly over Streamable HTTP.

## Hosted endpoint

Point any Streamable HTTP MCP client at the free Cloudflare Worker endpoint.

```text
https://shodan-internetdb-ip-intel-mcp.lipmichal.workers.dev/mcp
```

## Available tools

| Tool | Purpose |
| --- | --- |
| `lookup_ip_intel` | Query Shodan InternetDB for open ports, CVEs, CPEs, hostnames, and tags on any public IPv4 address |
| `check_ip_vulnerabilities` | Audit observed CVE exposures and CPE fingerprints with risk levels and NVD links |
| `audit_ip_open_ports` | Classify exposed ports by service name and flag high-risk ports such as RDP, SMB, Redis, and databases |
| `batch_lookup_ips` | Query up to 10 public IPv4 addresses in parallel for consolidated attack-surface triage |
| `resolve_and_audit_host` | Resolve a domain to IPv4 via Google DoH and audit each IP against Shodan InternetDB |

## Client configuration

Add the remote URL to Claude Desktop, Cursor, or VS Code MCP settings.

```json
{
  "mcpServers": {
    "shodan-internetdb-ip-intel": {
      "url": "https://shodan-internetdb-ip-intel-mcp.lipmichal.workers.dev/mcp"
    }
  }
}
```

## Run locally over stdio

You can also run the server locally on Node 20 or newer over stdio.

```bash
npm install
npm run build
npm start
```

## Compliance and reliability

Every upstream request queries `https://internetdb.shodan.io/` with a clear `User-Agent` header (`mcpstamp-shodan-internetdb/1.0`) and automatic retry on transient network or 5xx errors. Cloudflare edge caching applies only to HTTP 2xx responses, so upstream faults don't stay cached. All five tools declare read-only, non-destructive, idempotent, open-world annotations, and private RFC 1918 addresses are rejected before hitting the upstream API.

## More MCP servers and readiness check

This server belongs to the public MCP directory maintained by MCPStamp and Zovo.

- [Free live-data MCP directory](https://www.mcpstamp.com/free-servers/) with hosted keyless endpoints and setup guides.
- [Free MCP readiness checker](https://www.mcpstamp.com/check/) to score any MCP server for Claude, ChatGPT, and registry submission.
- [MCP Readiness Audit ($490)](https://www.mcpstamp.com/services/#audit) for teams shipping a production server who want a hands-on security, schema, and store review.
- [Zovo Pro MCP Bundle ($39 one-time)](https://mcp.zovo.one/buy/bundle?src=gh.shodan-internetdb-ip-intel-mcp) with hosted commercial servers and priority endpoints.
