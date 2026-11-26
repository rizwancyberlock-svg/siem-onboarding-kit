# Privileged Access Management (CyberArk, ARCON)

**Category:** Identity · **Priority:** P1 - onboard first

> The vault holds the keys to the kingdom. Vault logins, password retrievals, safe and policy changes and session-recording health tell you whether privileged access is being abused - and the PAM jump hosts are the baseline for detecting PAM bypass.

## What to collect

| Event / table | Why it matters |
|---|---|
| Vault / PVWA authentication | Logins and failures, including built-in Administrator / Master |
| Credential retrieval | Retrieve / view / show password events (CyberArk message 295) |
| Safe, member and policy changes | Permissions, master policy, platform changes |
| Session management (PSM / ARCON sessions) | Session start / end, recording status |

## Configure the source

1. CyberArk: configure the Vault's SIEM integration in DBParm.ini (SyslogServerIP, SyslogMessageCodeFilter, SyslogTranslatorFile = Syslog\Arcsight.sef or the CEF translator) and send over TCP/TLS.
2. ARCON: enable syslog export of audit and session logs from the ARCON PAM server.
3. Create the SIEM reference list / watchlist of PAM jump-server subnets - the 'PAM bypass' detection compares admin logons against it.

## Noise to manage

- CPM verify / reconcile operations (automated) - keep them, but exclude the CPM service account in user-behaviour rules.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Syslog via Bindplane with the CyberArk parser (verify the CyberArk / ARCON ingestion labels; ARCON usually needs a custom parser). |
| Microsoft Sentinel | CyberArk Enterprise Password Vault (EPV) Events via AMA (CEF into CommonSecurityLog); ARCON via Syslog / CEF with a parser function. |
| Splunk | Splunk Add-on for CyberArk (cyberark:epv:cef); ARCON via syslog TA. |
| IBM QRadar | CyberArk Vault DSM; ARCON via Universal DSM or vendor-supplied DSM. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| vault / PAM server | 0.5 - 10 | 0.03 - 0.52 |

Average event size assumed: ~600 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Vault user | principal.user.userid | SourceUserName | user | username |
| Target account | target.user.userid | DestinationUserName | dest_user | Target Username |
| Safe / target system | target.resource.name | parsed: Safe / DeviceCustomString | object | Object Name |
| Action / message id | metadata.product_event_type | DeviceEventClassID / Activity | signature_id | Event Name |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.vendor_name = /cyber-?ark|arcon/ nocase
$action = metadata.product_event_type
match:
  $action
outcome:
  $events = count(metadata.id)
order:
  $events desc
limit:
  25
```

**Microsoft Sentinel**

```kql
CommonSecurityLog
| where TimeGenerated > ago(24h)
| where DeviceVendor has_any ("Cyber-Ark", "CyberArk", "ARCON")
| summarize Events = count(), Actions = dcount(DeviceEventClassID), LastSeen = max(TimeGenerated) by DeviceVendor, DeviceProduct
```

**Splunk**

```spl
index=* (sourcetype="cyberark:epv:cef" OR sourcetype=*arcon*) earliest=-24h
| stats count AS events latest(_time) AS last_seen BY sourcetype
```

**IBM QRadar**

```sql
SELECT QIDNAME(qid) AS event_name, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%CyberArk%' OR LOGSOURCETYPENAME(devicetype) ILIKE '%ARCON%'
GROUP BY qid
ORDER BY events DESC
LAST 24 HOURS
```

## Acceptance checks

- [ ] A test password retrieval shows the vault user AND the target account.
- [ ] PSM session start / end events arrive with the target system.
- [ ] The PAM jump-host list in the SIEM matches the actual PSM / ARCON servers.

## Detections this source unlocks

- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/pam/cyberark`, `rules/pam/arcon`, `rules/pam/generic`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (CyberArk Vault CEF (abridged))

Synthetic example - all names and addresses are fictitious.

```
CEF:0|Cyber-Ark|Vault|13.2|295|Retrieve password|5|suser=jdoe duser=Administrator dhost=SRV-DB-01 cs2=Windows-Domain-Admins cs2Label=Safe Name shost=10.10.1.25
```

[← All log sources](../SOURCES.md)
