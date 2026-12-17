# Domain Audit Monitor — WHOIS, DNS & SPF/DMARC/DKIM Changes

**▶ Run it on Apify: https://apify.com/mukedlii/domain-audit-monitor**


**Domain problems are silent: a DMARC policy quietly drops to `none`, an SPF record breaks during a provider migration, a client domain slides to 30 days from expiry — and nobody notices until mail lands in spam or the site vanishes.** This Actor audits domains against the registry's RDAP service and public DNS, parses and *validates* SPF, DMARC and DKIM (not just "detected"), scores email authentication 0–100, and — on scheduled runs — returns **only the domains whose audit changed**. No API keys, no proxies.

## What it does

| Input | Output |
| --- | --- |
| One or more domains | Registrar, creation/expiry dates, days to expiry, status, nameservers, MX and CAA records |
| Every run | Parsed SPF (terminal mechanism, lookup count vs the RFC 7208 limit of 10), DMARC policy, DKIM selectors found, a 0–100 email-auth score and a plain-language issues list |
| `onlyChanges` on (default) + a schedule | Later runs contain only changed domains, with `changedFields` saying exactly what moved: `registration`, `nameservers`, `mailRouting`, `spf`, `dmarc`, `dkim`, `score` |

## Pricing

Pay per event, platform usage included in the event prices:

- **Domain audited: $0.0025** — $2.50 per 1,000 domains
- **Domain change delivered: $0.005** — $5.00 per 1,000 delivered change rows
- Domains that cannot be audited at all are **never charged**

**Worked example:** an agency watching 200 client domains daily pays 200 × $0.0025 = $0.50/day in audits, plus a few cents for the handful of domains that actually changed.

## Input

```json
{
  "domains": ["google.com", "github.com", "your-client.com"],
  "onlyChanges": true,
  "dkimSelectors": []
}
```

| Field | Description |
| --- | --- |
| `domains` | Domains to audit. Bare domains or full URLs both work. |
| `onlyChanges` | Delta mode (default on): only domains whose audit changed since the previous run. The first run emits every audited domain as a `new` baseline row. |
| `dkimSelectors` | DKIM selectors to probe. Empty = built-in list (`default`, `google`, `selector1`, `selector2`, `k1`, `mail`, `dkim`). |

## Output

One row per delivered domain: `domain`, `changeType` (`new` / `changed` / `current` / `audit-failed`), `changedFields`, `registrar`, `createdAt`, `expiresAt`, `daysToExpiry`, `domainStatus`, `nameservers`, `mxRecords`, `caaRecords`, `spfRecord`, `spfAllMechanism`, `spfLookupCount`, `dmarcRecord`, `dmarcPolicy`, `dkimSelectorsFound`, `emailAuthScore`, `issues`, `error`, `fetchedAt`, `runId`.

## Notes

- Registration data comes from the registry's RDAP service (via rdap.org) and DNS from Google Public DNS-over-HTTPS. RDAP coverage varies by TLD; where a registry offers no RDAP service, the row says so in `issues` and the DNS audit still runs.
- The SPF lookup count is a first-level estimate (includes, a, mx, ptr, exists, redirect) — enough to catch records drifting toward the 10-lookup limit.
- Delta state is kept per domain in a named key-value store.
