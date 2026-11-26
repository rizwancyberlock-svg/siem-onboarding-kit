# Web Application Firewalls (F5 ASM, FortiWeb, Haltdos, Azure Application Gateway / Front Door WAF)

**Category:** Web · **Priority:** P2 - high value

> Internet-facing applications are a top initial-access path. WAF logs show what was attacked, what was blocked and - most importantly - what passed through in detection mode.

## What to collect

| Event / table | Why it matters |
|---|---|
| Attack / violation logs | Rule id, signature, action (blocked / passed), request URI, client IP |
| Access logs (optional) | Full request log for passed-request investigation |
| Admin / audit logs | Management logins and policy changes |

## Configure the source

1. F5 ASM: Security > Event Logs > Logging Profiles - remote storage to the collector (Splunk / ArcSight / generic key-value format).
2. Azure Application Gateway / Front Door: diagnostic setting with ApplicationGatewayFirewallLog / FrontDoorWebApplicationFirewallLog to the workspace.
3. Log the true client IP (X-Forwarded-For behind CDNs / load balancers).
4. Track which policies are in transparent / detection mode - those are the ones where attacks reach the app.

## Noise to manage

- Bot / crawler violations on public marketing sites.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Syslog via Bindplane with the product parser (e.g. F5_ASM, FORTINET_FORTIWEB); Azure WAF via Event Hub feed (AZURE_WAF / Azure diagnostics). |
| Microsoft Sentinel | Azure WAF: diagnostic settings into AzureDiagnostics (or resource-specific AGWFirewallLogs). F5 / FortiWeb / others: CEF via AMA into CommonSecurityLog. |
| Splunk | Splunk Add-on for F5 BIG-IP, Fortinet FortiWeb add-on, Microsoft Cloud Services add-on for Azure WAF (CIM Web / IDS). |
| IBM QRadar | F5 Networks BIG-IP ASM DSM, Fortinet FortiWeb DSM, Microsoft Azure Platform DSM (Event Hubs) for Azure WAF. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| application with 1M requests/day (violations only) | 0.2 - 5 | 0.02 - 0.52 |
| application with 1M requests/day (full access log) | 10 - 15 | 1.04 - 1.56 |

Average event size assumed: ~1200 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Client IP | principal.ip | clientIp_s / SourceIP | src | sourceip |
| Request | target.url | requestUri_s / RequestURL | url / uri | URL |
| Rule / signature | security_result.rule_name | ruleId_s / Message | signature | Event Name |
| Action | security_result.action | action_s / DeviceAction | action | Outcome |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.event_type = "NETWORK_HTTP"
security_result.rule_name != ""
$product = metadata.product_name
match:
  $product
outcome:
  $violations = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
```

**Microsoft Sentinel**

```kql
AzureDiagnostics
| where TimeGenerated > ago(24h)
| where Category in ("ApplicationGatewayFirewallLog", "FrontDoorWebApplicationFirewallLog")
| summarize Matches = count(), LastSeen = max(TimeGenerated) by Resource, Category
```

**Splunk**

```spl
| tstats count latest(_time) AS last_seen FROM datamodel=Web WHERE earliest=-24h BY Web.vendor_product, Web.action
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%ASM%' OR LOGSOURCETYPENAME(devicetype) ILIKE '%FortiWeb%' OR LOGSOURCETYPENAME(devicetype) ILIKE '%Azure%'
GROUP BY logsourceid
LAST 24 HOURS
```

## Acceptance checks

- [ ] Client IP is the real internet client, not the CDN / load balancer.
- [ ] Both blocked and passed (detection-mode) actions are distinguishable.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `AzureDiagnostics`, `CommonSecurityLog`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/web/generic`, `rules/web/f5`, `rules/web/fortiweb`, `rules/web/haltdos`, `rules/web/azure_waf`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (Azure Application Gateway WAF log (JSON, abridged))

Synthetic example - all names and addresses are fictitious.

```
{"category":"ApplicationGatewayFirewallLog","properties":{"clientIp":"203.0.113.80","requestUri":"/products?id=1%27%20union%20select%20null--",
 "ruleSetType":"OWASP_CRS","ruleId":"942100","message":"SQL Injection Attack Detected via libinjection","action":"Blocked","hostname":"shop.example.com"}}
```

[← All log sources](../SOURCES.md)
