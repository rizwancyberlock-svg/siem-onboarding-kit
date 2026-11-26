# Cisco ASA / Firepower Threat Defense

**Category:** Network · **Priority:** P2 - high value

> Perimeter connections, AnyConnect VPN authentication, admin commands and threat-detection events from one of the most widely deployed firewalls.

## What to collect

| Event / table | Why it matters |
|---|---|
| 302013-302016 / 106023 | Connection built / teardown, ACL deny |
| 113004 / 113005 / 113015 | AAA authentication success / failure |
| 722022-722051 / 716001 | AnyConnect / WebVPN sessions |
| 111008 / 111010 / 502103 | Commands executed, config changes, privilege changes |
| 733100-733102 | Threat detection (rate exceeded, scanning) |

## Configure the source

1. logging enable; logging timestamp; logging host <iface> <collector> tcp/1470 (TCP for reliability); logging trap informational.
2. Use 'logging device-id hostname' so every message identifies the firewall.
3. Enable 'threat-detection basic-threat' and 'threat-detection scanning-threat'.

## Noise to manage

- 302020/302021 (ICMP built/teardown) and 305011/305012 (NAT translations) - disable with 'no logging message <id>' if volume hurts.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Syslog to Bindplane / SecOps forwarder, ingestion label CISCO_ASA_FIREWALL (FTD: CISCO_FIREPOWER_FIREWALL). |
| Microsoft Sentinel | Cisco ASA/FTD via AMA connector into CommonSecurityLog. |
| Splunk | Splunk Add-on for Cisco ASA (sourcetype cisco:asa); FTD via eStreamer / Cisco Secure Firewall app. |
| IBM QRadar | Cisco Adaptive Security Appliance (ASA) DSM via syslog. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| firewall per 1,000 users | 80 - 800 | 2.07 - 20.74 |

Average event size assumed: ~300 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Message id | metadata.product_event_type | DeviceEventClassID | message_id | Event Name |
| Source / destination | principal.ip / target.ip | SourceIP / DestinationIP | src / dest | sourceip / destinationip |
| User (VPN / AAA) | target.user.userid | DestinationUserName | user | username |
| Action | security_result.action | DeviceAction | action | Event Name |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.log_type = "CISCO_ASA_FIREWALL"
$id = metadata.product_event_type
match:
  $id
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
| where DeviceVendor == "Cisco" and DeviceProduct has_any ("ASA", "Firepower", "FTD")
| summarize Events = count(), MessageIds = dcount(DeviceEventClassID), LastSeen = max(TimeGenerated) by Computer
```

**Splunk**

```spl
index=* sourcetype=cisco:asa earliest=-24h
| stats count AS events dc(message_id) AS message_ids latest(_time) AS last_seen BY host
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Adaptive Security%'
GROUP BY logsourceid
LAST 24 HOURS
```

## Acceptance checks

- [ ] 113015 (AAA reject) appears after a test VPN login failure.
- [ ] Messages carry the device hostname, not just an IP.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `CommonSecurityLog`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/network/cisco_asa`, `rules/network/generic`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (Cisco ASA syslog)

Synthetic example - all names and addresses are fictitious.

```
<166>Nov 20 2026 09:40:12 ASA-EDGE-01 : %ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : server = 10.0.0.5 : user = svc_backup : user IP = 203.0.113.50
```

[← All log sources](../SOURCES.md)
