# DNS (Windows DNS, Cisco Umbrella, Infoblox, Zscaler)

**Category:** Network · **Priority:** P1 - onboard first

> Every C2 channel, DGA, DNS tunnel and phishing click starts with a DNS lookup. Protective DNS (Umbrella) adds verdicts; resolver logs add the full picture.

## What to collect

| Event / table | Why it matters |
|---|---|
| Query logs | Client IP, query name, type, response code |
| Protective DNS verdicts | Blocked categories (malware, C2, phishing, newly seen domains, DNS tunneling) |

## Configure the source

1. Windows DNS: enable analytical / debug query logging via the Windows DNS Events via AMA connector (Sentinel) or the DNS debug log / ETW (other SIEMs).
2. Cisco Umbrella: export DNS logs to the Cisco-managed or your own S3 bucket and pull from there.
3. Make sure the logs keep the REAL client IP - logging only the DNS forwarder hides every infected host.

## Noise to manage

- Internal AD SRV / SOA lookups and reverse lookups dominate volume - filter at the collector if needed.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Windows DNS via Bindplane (ingestion label WINDOWS_DNS); Cisco Umbrella via S3 feed (CISCO_UMBRELLA_DNS); Infoblox via syslog (INFOBLOX_DNS). |
| Microsoft Sentinel | Windows DNS Events via AMA (ASimDnsActivityLogs), Cisco Umbrella connector, Infoblox connector - all normalized through the ASIM DNS parser (_Im_Dns). |
| Splunk | Splunk Add-on for Microsoft DNS / Cisco Umbrella add-on / Infoblox add-on, CIM Network_Resolution data model. |
| IBM QRadar | Microsoft DNS Debug DSM, Cisco Umbrella DSM (Amazon S3 protocol), Infoblox NIOS DSM. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| 1,000 users (query logs) | 60 - 250 | 1.56 - 6.48 |
| 1,000 users (Umbrella blocks only) | 0.5 - 5 | 0.01 - 0.13 |

Average event size assumed: ~300 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Client | principal.ip / principal.hostname | SrcIpAddr | src | sourceip |
| Query | network.dns.questions.name | DnsQuery | query | DNS Query |
| Response code | network.dns.response_code | DnsResponseCodeName | reply_code | Response Code |
| Category / verdict | security_result.category_details | ThreatCategory / EventResultDetails | category | Category |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.event_type = "NETWORK_DNS"
$product = metadata.product_name
match:
  $product
outcome:
  $queries = count(metadata.id)
  $clients = count_distinct(principal.ip)
  $last_seen = max(metadata.event_timestamp.seconds)
```

**Microsoft Sentinel**

```kql
_Im_Dns(starttime = ago(24h))
| summarize Queries = count(), Clients = dcount(SrcIpAddr), LastSeen = max(TimeGenerated) by EventProduct
```

**Splunk**

```spl
| tstats count dc(DNS.src) AS clients latest(_time) AS last_seen FROM datamodel=Network_Resolution WHERE earliest=-24h BY DNS.vendor_product
```

**IBM QRadar**

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS source_type, COUNT(*) AS queries, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%DNS%' OR LOGSOURCETYPENAME(devicetype) ILIKE '%Umbrella%'
GROUP BY devicetype
LAST 24 HOURS
```

## Acceptance checks

- [ ] Clients count is in the same order as the number of endpoints (not 2-3 forwarders).
- [ ] NXDOMAIN responses are present (DGA detection depends on response codes).

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `_Im_Dns`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/network/cisco_umbrella`, `rules/network/generic`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (Cisco Umbrella DNS log (CSV))

Synthetic example - all names and addresses are fictitious.

```
"2026-11-20 09:50:03","WS-0142","WS-0142","10.20.5.44","198.51.100.10","Blocked","1 (A)","NOERROR","x7k2q9zt0vbn4m1lp8rc.example-c2.net.","Malware,Command and Control"
```

[← All log sources](../SOURCES.md)
