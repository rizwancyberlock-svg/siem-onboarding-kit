# SentinelOne Singularity (threats, activities)

**Category:** Endpoint · **Priority:** P2 - high value

> SentinelOne threat verdicts with mitigation status, and management activities such as agent uninstall or anti-tamper changes.

## What to collect

| Event / table | Why it matters |
|---|---|
| Threats | Threat name, classification, confidence, mitigation status |
| Activities | Agent disabled / uninstalled, policy changes, console logins |
| Deep Visibility (optional) | Raw telemetry via Cloud Funnel / data lake export |

## Configure the source

1. Create a service user / API token with read access to threats and activities.
2. Pull threats and activities via the Management API (or syslog integration from the console).
3. Alert on any 'not mitigated' threat and on anti-tamper / agent-disable activities.

## Noise to manage

- Suspicious-classification threats from PUA / adware - tune within S1 policies.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | SentinelOne integration (API feed / Cloud Funnel). Verify the SentinelOne ingestion labels in your tenant's supported log types. |
| Microsoft Sentinel | SentinelOne connector (API-based) into SentinelOne_CL / ASIM; alerts can also be sent through the Microsoft Graph security connector. |
| Splunk | SentinelOne App for Splunk (API inputs). |
| IBM QRadar | SentinelOne DSM (syslog / API). |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| endpoint (threats + activities) | 0.0005 - 0.01 | 0.00 - 0.00 |

Average event size assumed: ~2000 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Host | principal.hostname | computerName | dest | Hostname |
| Threat | security_result.threat_name | threatName | signature | Threat Name |
| Mitigation | security_result.action | mitigationStatus | action | Outcome |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.vendor_name = /sentinel ?one/ nocase
$type = metadata.event_type
match:
  $type
outcome:
  $events = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
```

**Microsoft Sentinel**

```kql
SecurityAlert
| where TimeGenerated > ago(7d)
| where ProductName has "SentinelOne" or ProviderName has "SentinelOne"
| summarize Alerts = count(), LastSeen = max(TimeGenerated) by AlertSeverity
```

**Splunk**

```spl
index=* sourcetype="sentinelone:channel:*" earliest=-7d
| stats count AS events latest(_time) AS last_seen BY sourcetype
```

**IBM QRadar**

```sql
SELECT QIDNAME(qid) AS event_name, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%SentinelOne%'
GROUP BY qid
LAST 7 DAYS
```

## Acceptance checks

- [ ] Mitigation status (mitigated / not mitigated) is parsed - the 'threat not mitigated' detection depends on it.

## Detections this source unlocks

- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/edr/sentinelone`, `rules/edr/generic`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (SentinelOne threat (JSON, abridged))

Synthetic example - all names and addresses are fictitious.

```
{"threatInfo":{"threatName":"Rclone.exe","classification":"Infostealer","confidenceLevel":"malicious","mitigationStatus":"not_mitigated"},
 "agentRealtimeInfo":{"agentComputerName":"FS-02"}}
```

[← All log sources](../SOURCES.md)
