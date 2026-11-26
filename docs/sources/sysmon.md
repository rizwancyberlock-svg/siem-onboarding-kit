# Microsoft Sysmon

**Category:** Endpoint · **Priority:** P1 - onboard first

> Free, high-fidelity endpoint telemetry - process trees with hashes, network connections, LSASS access, registry and file events. The best option for endpoints without a full EDR feed in the SIEM.

## What to collect

| Event / table | Why it matters |
|---|---|
| 1 | Process creation (command line, hashes, parent) |
| 3 | Network connection (filter heavily) |
| 6 / 7 | Driver loaded / image loaded (BYOVD, DLL sideloading) |
| 8 / 10 | CreateRemoteThread / ProcessAccess (injection, LSASS access) |
| 11 / 23 / 26 | File created / deleted (web shells, ransom notes, backup deletion) |
| 12 / 13 / 14 | Registry create, set, rename (persistence) |
| 22 | DNS query (per process) |

## Configure the source

1. Start from a well-maintained community configuration (SwiftOnSecurity sysmon-config or Olaf Hartong sysmon-modular) and tune it to your estate - never run Sysmon with an empty config.
2. Restrict event 10 (ProcessAccess) to TargetImage lsass.exe and a few sensitive processes; unfiltered it is enormous.
3. Hash with SHA256 (and IMPHASH if you hunt on it).
4. Deploy and update the config centrally (GPO, Intune, SCCM) and track the config version in a registry value you can query.

## Noise to manage

- Event 3 for browsers and Teams - exclude by image or keep only connections from LOLBins and script hosts.
- Event 7 (image load) unfiltered - only include unsigned or user-path images.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Bindplane agent / SecOps forwarder reading Microsoft-Windows-Sysmon/Operational, ingestion label WINDOWS_SYSMON. |
| Microsoft Sentinel | Azure Monitor Agent with a custom Data Collection Rule XPath 'Microsoft-Windows-Sysmon/Operational!*' into the Event table; deploy the Microsoft Sysmon ASIM parsers to normalize it. |
| Splunk | Universal Forwarder with the Splunk Add-on for Sysmon (sourcetype XmlWinEventLog:Microsoft-Windows-Sysmon/Operational), CIM Endpoint data model. |
| IBM QRadar | WinCollect with the Microsoft Windows Security Event Log DSM (Sysmon events are parsed by the same DSM). |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| server | 1 - 8 | 0.09 - 0.69 |
| workstation | 0.5 - 4 | 0.04 - 0.35 |

Average event size assumed: ~1000 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Process path | target.process.file.full_path | EventData Image (Event table) / TargetProcessName (ASIM) | process_path | Process Path |
| Command line | target.process.command_line | CommandLine (ASIM) | process | Process CommandLine |
| Parent process | principal.process.file.full_path | ActingProcessName (ASIM) | parent_process_path | Parent Process Path |
| Hash | target.process.file.sha256 | TargetProcessSHA256 (ASIM) | process_hash | SHA256 Hash |
| Host | principal.hostname | Computer | dest | Hostname |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.product_name = /sysmon/ nocase
$host = principal.hostname
$event = metadata.product_event_type
match:
  $host, $event
outcome:
  $events = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
order:
  $last_seen asc
```

**Microsoft Sentinel**

```kql
Event
| where TimeGenerated > ago(24h)
| where Source == "Microsoft-Windows-Sysmon"
| summarize Events = count(), EventIDs = make_set(EventID), LastSeen = max(TimeGenerated) by Computer
| order by LastSeen asc
```

**Splunk**

```spl
index=* sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=-24h
| stats count AS events values(EventCode) AS event_ids latest(_time) AS last_seen BY host
| sort last_seen
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Microsoft Windows%' AND "EventID" IN ('1', '3', '10', '11', '13', '22')
GROUP BY logsourceid
LAST 24 HOURS
```

## Acceptance checks

- [ ] Event 1 includes Hashes and ParentCommandLine.
- [ ] Event 10 is present for lsass.exe on servers (credential-theft detections need it).
- [ ] Every endpoint reports the same Sysmon config version.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `Event`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/windows`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (Sysmon event 1 (abridged))

Synthetic example - all names and addresses are fictitious.

```
<Event><System><EventID>1</EventID><Computer>WS-0142.corp.example.com</Computer></System><EventData>
<Data Name="Image">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>
<Data Name="CommandLine">powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA...</Data>
<Data Name="ParentImage">C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE</Data>
<Data Name="User">CORP\a.khan</Data><Data Name="Hashes">SHA256=3F1C...</Data></EventData></Event>
```

[← All log sources](../SOURCES.md)
