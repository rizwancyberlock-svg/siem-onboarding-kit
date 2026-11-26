# CrowdStrike Falcon (detections, audit, optional FDR telemetry)

**Category:** Endpoint · **Priority:** P1 - onboard first

> Falcon detections with process context and analyst-ready severity, plus console audit events (RTR sessions, policy changes) - and optionally full Falcon Data Replicator telemetry for hunting.

## What to collect

| Event / table | Why it matters |
|---|---|
| Detection summary / alerts | Every Falcon detection with severity, tactic, technique and process tree |
| Audit events | Console logins, Real Time Response sessions, prevention policy and exclusion changes |
| Falcon Data Replicator (optional) | Raw endpoint telemetry (process, network, DNS) - high volume, high value for hunting |

## Configure the source

1. Create an API client in Falcon (Event streams: Read; Alerts: Read; for FDR request the feed from CrowdStrike).
2. Use the Falcon SIEM Connector or Event Streams API for detections and audit events.
3. Alert on prevention-policy and exclusion changes - attackers with console access disable protection there.

## Noise to manage

- Informational / low detections from ML 'cloud-based' models in some estates - tune in Falcon, not in the SIEM.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | CrowdStrike Falcon integration: alerts/detections and Falcon Data Replicator (FDR) via S3/SQS feed. Common ingestion labels: CS_DETECTS (detections), CS_EDR (FDR telemetry), CS_ALERTS. |
| Microsoft Sentinel | CrowdStrike Falcon Data Replicator connector (CrowdStrike_* tables / ASIM) and the CrowdStrike Falcon API connector for alerts and audit. |
| Splunk | CrowdStrike Falcon Event Streams Technical Add-On and CrowdStrike FDR add-on. |
| IBM QRadar | CrowdStrike Falcon DSM (Event Streams / syslog). |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| endpoint (detections + audit only) | 0.0005 - 0.005 | 0.00 - 0.00 |
| endpoint (FDR telemetry) | 2 - 15 | 0.43 - 3.24 |

Average event size assumed: ~2500 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Host | principal.hostname | ComputerName | dest | Hostname |
| Severity | security_result.severity | Severity | severity | Severity |
| Tactic / technique | security_result.attack_details | Tactic / Technique | mitre_technique_id | Category |
| Command line | target.process.command_line | CommandLine | process | Process CommandLine |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.vendor_name = /crowdstrike/ nocase
$type = metadata.log_type
match:
  $type
outcome:
  $events = count(metadata.id)
  $hosts = count_distinct(principal.hostname)
  $last_seen = max(metadata.event_timestamp.seconds)
```

**Microsoft Sentinel**

```kql
SecurityAlert
| where TimeGenerated > ago(7d)
| where ProductName has "CrowdStrike" or ProviderName has "CrowdStrike"
| summarize Alerts = count(), LastSeen = max(TimeGenerated) by AlertSeverity
```

**Splunk**

```spl
index=* sourcetype="CrowdStrike:Event:Streams:JSON" earliest=-7d
| stats count AS events latest(_time) AS last_seen BY metadata.eventType
```

**IBM QRadar**

```sql
SELECT QIDNAME(qid) AS event_name, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%CrowdStrike%'
GROUP BY qid
LAST 7 DAYS
```

## Acceptance checks

- [ ] A test detection (e.g. the CrowdStrike 'choice /m crowdstrike_sample_detection' test) reaches the SIEM within minutes.
- [ ] Audit events include RemoteResponseSessionStartEvent when an RTR session is opened.

## Detections this source unlocks

- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/edr/crowdstrike`, `rules/edr/generic`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (Falcon detection event (JSON, abridged))

Synthetic example - all names and addresses are fictitious.

```
{"metadata":{"eventType":"DetectionSummaryEvent"},"event":{"ComputerName":"WS-0142","Severity":4,"SeverityName":"High",
 "Tactic":"Credential Access","Technique":"OS Credential Dumping","CommandLine":"rundll32.exe comsvcs.dll, MiniDump 712 l.dmp full"}}
```

[← All log sources](../SOURCES.md)
