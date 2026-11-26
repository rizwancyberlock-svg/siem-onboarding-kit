# Microsoft Defender for Endpoint (Defender XDR raw data)

**Category:** Endpoint · **Priority:** P1 - onboard first

> Full EDR telemetry for Windows, macOS and Linux - process, network, file, registry and API-level events plus Defender alerts. In Sentinel it unlocks the largest share of endpoint detections.

## What to collect

| Event / table | Why it matters |
|---|---|
| DeviceProcessEvents | Process creation with command lines and hashes |
| DeviceNetworkEvents | Network connections with initiating process |
| DeviceFileEvents | File create / modify / rename / delete |
| DeviceRegistryEvents | Registry changes |
| DeviceEvents | Rich security events: LSASS access, injection, ASR blocks, AV detections, USB, driver loads |
| DeviceImageLoadEvents / DeviceFileCertificateInfo | DLL loads and signature data |
| DeviceInfo / DeviceLogonEvents | Inventory and logons |
| AlertInfo / AlertEvidence | Defender XDR alerts with evidence |

## Configure the source

1. Onboard all devices to Defender for Endpoint and set the Defender XDR connector to stream the Device* tables you need (each table is billed separately in Sentinel - start with Process, Network, File, Registry, Events).
2. Turn on Tamper Protection, network protection (block mode) and the ASR rules in block or audit mode - their events feed several detections.
3. Enable the Microsoft Defender for Endpoint ↔ Defender for Cloud Apps integration if you want unsanctioned-app blocking telemetry.

## Noise to manage

- DeviceNetworkEvents is the largest table; consider filtering at the DCR level (transformations) for high-volume benign processes.
- DeviceImageLoadEvents is extremely chatty - stream it only if you have hunting use cases for it.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Microsoft Defender for Endpoint integration (alerts and/or advanced-hunting streaming via Event Hubs / Azure Storage), parsed into UDM by the Google-maintained Defender parsers. Verify the ingestion labels for alerts vs. raw events in your tenant's supported log types. |
| Microsoft Sentinel | Microsoft Defender XDR connector: enable incident sync and stream the Device* advanced-hunting tables. Raw events land in Device* tables, alerts in SecurityAlert / AlertInfo / AlertEvidence. |
| Splunk | Splunk Add-on for Microsoft Security (Defender alerts / incidents) and Event Hubs streaming for advanced-hunting tables (Splunk Add-on for Microsoft Cloud Services). |
| IBM QRadar | Microsoft 365 Defender DSM (alerts via the Microsoft 365 Defender REST API protocol); raw advanced-hunting events via Azure Event Hubs protocol. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| device (Device* tables streamed) | 0.1 - 0.5 | 0.01 - 0.03 |

Average event size assumed: ~800 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Host | principal.hostname | DeviceName | dest | Hostname |
| User | principal.user.userid | AccountName / InitiatingProcessAccountName | user | username |
| Process path | target.process.file.full_path | FolderPath | process_path | Process Path |
| Command line | target.process.command_line | ProcessCommandLine | process | Process CommandLine |
| Parent process | principal.process.file.full_path | InitiatingProcessFolderPath | parent_process_path | Parent Process Path |
| Remote IP / URL | target.ip / target.url | RemoteIP / RemoteUrl | dest_ip / url | destinationip / URL |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.product_name = /defender/ nocase
$event_type = metadata.event_type
match:
  $event_type
outcome:
  $events = count(metadata.id)
  $hosts = count_distinct(principal.hostname)
  $last_seen = max(metadata.event_timestamp.seconds)
order:
  $events desc
```

**Microsoft Sentinel**

```kql
union withsource = Table DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceRegistryEvents, DeviceEvents
| where TimeGenerated > ago(24h)
| summarize Events = count(), Devices = dcount(DeviceName), LastSeen = max(TimeGenerated) by Table
| order by Table asc
```

**Splunk**

```spl
index=* sourcetype="ms365:defender:*" earliest=-24h
| stats count AS events dc(host) AS devices latest(_time) AS last_seen BY sourcetype
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Defender%'
GROUP BY logsourceid
LAST 24 HOURS
```

## Acceptance checks

- [ ] Device count in the SIEM matches the onboarded device count in the Defender portal (within a few %).
- [ ] DeviceEvents contains OpenProcessApiCall, AntivirusDetection and Asr* action types.
- [ ] Linux / macOS devices appear too if they are onboarded.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceEvents`, `DeviceFileCertificateInfo`, `DeviceInfo`, `DeviceImageLoadEvents`, `AlertInfo`, `AlertEvidence`, `SecurityAlert`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/windows`, `rules/linux`, `rules/edr/defender_xdr`, `rules/edr/generic`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (DeviceProcessEvents row (JSON, abridged))

Synthetic example - all names and addresses are fictitious.

```
{"Timestamp":"2026-11-20T09:15:41Z","DeviceName":"ws-0142.corp.example.com","AccountName":"a.khan","FileName":"rundll32.exe",
 "ProcessCommandLine":"rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 712 C:\\Users\\Public\\l.dmp full",
 "InitiatingProcessFileName":"cmd.exe","SHA256":"9a2b...","ActionType":"ProcessCreated"}
```

[← All log sources](../SOURCES.md)
