# Windows Security Event Log

**Category:** Endpoint & Identity · **Priority:** P1 - onboard first

> The backbone of on-prem detection: logons, Kerberos, account and group changes, process creation, service and task installs. Domain controllers are the single most valuable Windows log source you will ever onboard.

## What to collect

| Event / table | Why it matters |
|---|---|
| 4624 / 4625 | Logon success / failure (with LogonType) |
| 4648 | Logon with explicit credentials (runas, lateral movement) |
| 4672 | Special privileges assigned (admin logon) |
| 4688 | Process creation - enable 'Include command line in process creation events' |
| 4697 / 7045 | Service installed (Security / System log) |
| 4698 / 4702 | Scheduled task created / updated |
| 4720 / 4722 / 4724 / 4738 | Account created / enabled / password reset / changed |
| 4728 / 4732 / 4756 | Member added to global / local / universal group |
| 4740 | Account locked out (DCs) |
| 4768 / 4769 / 4771 / 4776 | Kerberos TGT / service ticket / pre-auth failure, NTLM validation (DCs) |
| 4662 / 5136 | Directory object access / change (DCSync, GPO changes) - DCs |
| 1102 / 104 | Security log cleared / other log cleared (System) |
| 4719 | Audit policy changed |

## Configure the source

1. Deploy Advanced Audit Policy by GPO (Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy). Enable Success+Failure for Logon, Account Logon, Account Management, Security Group Management, Process Creation, Security System Extension, Directory Service Changes (DCs) and Audit Policy Change.
2. Enable 'Include command line in process creation events' (Administrative Templates > System > Audit Process Creation).
3. Raise the Security log size to at least 1 GB on DCs and 256 MB on servers so events survive collection outages.
4. Collect the System log for 7045 (service install) and 104 (log cleared) - 4697 needs an extra audit subcategory most environments never enable.
5. Prioritise domain controllers, then Tier-0/Tier-1 servers, then workstations (or let EDR cover workstations).

## Noise to manage

- 4624 LogonType 3 from computer accounts (names ending in $) on DCs - filter at the collector if volume is a problem, but keep 4625.
- 5156 / 5158 (Windows Filtering Platform) - very high volume, low value if you already have firewall logs.
- 4663 object access without a scoped SACL - only enable on specific sensitive folders.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Bindplane agent (or the legacy Google SecOps forwarder) reading the Security and System channels, ingestion label WINEVTLOG. Alternatively forward via Windows Event Forwarding (WEF) to a collector and ship from there. |
| Microsoft Sentinel | Azure Monitor Agent + 'Windows Security Events via AMA' connector with a Data Collection Rule. Use 'Common' as a baseline, or a custom XPath DCR that adds the event IDs above. System-log events (7045, 104) go to the Event table through a second DCR. |
| Splunk | Splunk Universal Forwarder with the Splunk Add-on for Microsoft Windows (sourcetypes XmlWinEventLog:Security / XmlWinEventLog:System), mapped to the CIM Authentication, Change and Endpoint data models. |
| IBM QRadar | WinCollect agent (managed) or MSRPC/WEF collection with the Microsoft Windows Security Event Log DSM. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| domain controller | 10 - 150 | 1.04 - 15.55 |
| member server | 0.5 - 5 | 0.05 - 0.52 |
| workstation | 0.2 - 2 | 0.02 - 0.21 |

Average event size assumed: ~1200 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| User (target) | target.user.userid | TargetUserName | user | username |
| User (actor) | principal.user.userid | SubjectUserName | src_user | Subject Username |
| Host | principal.hostname / target.hostname | Computer | dest / host | Hostname |
| Source IP | principal.ip | IpAddress | src | sourceip |
| Event ID | metadata.product_event_type | EventID | EventCode | EventID |
| Logon type | extensions.auth.mechanism | LogonType | Logon_Type | Logon Type |
| Process path | target.process.file.full_path | NewProcessName | process_path | Process Path |
| Command line | target.process.command_line | CommandLine | process | Process CommandLine |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.product_name = /windows/ nocase
metadata.vendor_name = "Microsoft"
$host = principal.hostname
match:
  $host
outcome:
  $events = count(metadata.id)
  $event_ids = count_distinct(metadata.product_event_type)
  $last_seen = max(metadata.event_timestamp.seconds)
order:
  $last_seen asc
```

**Microsoft Sentinel**

```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| summarize Events = count(), EventIDs = dcount(EventID), Has4688CommandLine = countif(EventID == 4688 and isnotempty(CommandLine)) > 0, LastSeen = max(TimeGenerated) by Computer
| order by LastSeen asc
```

**Splunk**

```spl
index=* sourcetype=XmlWinEventLog:Security earliest=-24h
| stats count AS events dc(EventCode) AS event_ids latest(_time) AS last_seen BY host
| sort last_seen
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Microsoft Windows%'
GROUP BY logsourceid
ORDER BY last_seen ASC
LAST 24 HOURS
```

## Acceptance checks

- [ ] 4688 events contain a populated CommandLine (otherwise most process detections are blind).
- [ ] Domain controllers send 4768/4769/4771 - Kerberoasting and spray detections depend on them.
- [ ] Events arrive within 5 minutes of TimeGenerated / event time (check ingestion delay).
- [ ] Each DC appears in the health query - a silent DC is a blind spot attackers love.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `SecurityEvent`, `Event`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/windows`, `rules/identity`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (Windows XML event (abridged))

Synthetic example - all names and addresses are fictitious.

```
<Event><System><EventID>4625</EventID><Computer>DC01.corp.example.com</Computer><TimeCreated SystemTime="2026-11-20T09:14:03Z"/></System>
<EventData><Data Name="TargetUserName">j.smith</Data><Data Name="TargetDomainName">CORP</Data><Data Name="LogonType">3</Data>
<Data Name="Status">0xc000006d</Data><Data Name="SubStatus">0xc000006a</Data><Data Name="IpAddress">10.20.5.44</Data></EventData></Event>
```

[← All log sources](../SOURCES.md)
