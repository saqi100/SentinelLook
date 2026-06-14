# Fair Usage Policy — DRAFT v0.1

> **Draft for review.** The specific limits below are placeholders — set them against your real infrastructure costs and the upstream API rate limits (OSV, CISA KEV) before launch.

**Last updated:** [DATE]

This Fair Usage Policy forms part of the [Terms of Service](./02-terms-of-service.md). It keeps the service fast and available for everyone and protects against abuse.

## 1. Why this exists
SentinelLook depends on shared infrastructure and third-party data sources with their own rate limits. Fair usage ensures one user's activity does not degrade the service for others.

## 2. Rate limits (indicative defaults)
| Plan | Lookups/day | Requests/minute |
|------|-------------|-----------------|
| Free | 25 | 10 |
| Pro | 1,000 | 60 |
| Business | Custom (per agreement) | Custom |

## 3. Scan quotas
File analysis and active-test scans are metered separately from name/version lookups because they consume more resources. Your remaining quota is shown in your account dashboard.

## 4. Acceptable patterns
The service is intended for interactive use and reasonable automated use within your plan limits. The following are **not** permitted and may trigger throttling or suspension:
- bulk scraping or harvesting of the database;
- sustained automated "hammering" beyond your rate limit;
- sharing a single account across an organization to bypass quotas;
- circumventing or attempting to circumvent rate limits or quotas.

## 5. Fairness controls
During unusual load we may apply temporary throttling to protect availability for all users. Persistent abuse may result in suspension under the Terms of Service and Acceptable Use Policy.

## 6. Need more?
If you regularly hit your limits, contact **sales@[yourdomain]** about a Business plan rather than working around the controls.

## 7. Changes
We may adjust limits to keep the service reliable and will reflect current limits in your account and documentation.
