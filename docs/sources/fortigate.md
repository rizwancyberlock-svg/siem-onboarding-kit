# Fortinet FortiGate firewall

**Category:** Network · **Priority:** P1 - onboard first

> Perimeter and internal segmentation traffic, VPN logins, admin activity and UTM verdicts (IPS, AV, web filter, botnet C2). Usually the first network source onboarded.

## What to collect

| Event / table | Why it matters |
|---|---|
| traffic (forward / local) | Allowed and denied sessions with bytes |
| event (system, VPN, user) | Admin logins, config changes (logid 0100044545-7), SSL-VPN logins / failures |
| utm (ips, virus, webfilter, app-ctrl, dns) | Threat verdicts and botnet / C2 detections |

## Configure the source

1. config log syslogd setting -> set status enable, set server <collector>, set format cef (or default + vendor parser), set mode reliable (TCP).
2. Enable 'log traffic all' on policies that matter (internet egress, inter-zone, VPN) - 'utm only' hides the denied and allowed baseline.
3. Enable logging of SSL-VPN events and admin events.
4. Make sure the firewall's own clock uses NTP; time skew breaks correlation.

## Noise to manage

- Local-in traffic to the firewall's own interfaces from the internet (blocked scans) - keep it, but don't alert on it.
- Broadcast / multicast traffic logs - disable at policy level.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Syslog to Bindplane / SecOps forwarder, ingestion label FORTINET_FIREWALL. |
| Microsoft Sentinel | CEF via AMA connector (Fortinet FortiGate Next-Generation Firewall via AMA) into CommonSecurityLog. |
| Splunk | Fortinet FortiGate Add-on for Splunk (sourcetype fgt_traffic, fgt_utm, fgt_event). |
| IBM QRadar | Fortinet FortiGate Security Gateway DSM via syslog. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| firewall per 1,000 users (log traffic all) | 150 - 1200 | 7.13 - 57.02 |
| firewall per 1,000 users (utm + denied only) | 10 - 120 | 0.48 - 5.70 |

Average event size assumed: ~550 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Source IP | principal.ip | SourceIP | src | sourceip |
| Destination IP / port | target.ip / target.port | DestinationIP / DestinationPort | dest / dest_port | destinationip / destinationport |
| Action | security_result.action | DeviceAction | action | Event Name |
| Bytes sent | network.sent_bytes | SentBytes | bytes_out | BytesSent |
| Log id / subtype | metadata.product_event_type | DeviceEventClassID | logid | Event Name |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.log_type = "FORTINET_FIREWALL"
$type = metadata.event_type
match:
  $type
outcome:
  $events = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
order:
  $events desc
```

**Microsoft Sentinel**

```kql
CommonSecurityLog
| where TimeGenerated > ago(24h)
| where DeviceVendor == "Fortinet"
| summarize Events = count(), Actions = make_set(DeviceAction, 10), LastSeen = max(TimeGenerated) by DeviceProduct, Computer
```

**Splunk**

```spl
index=* sourcetype=fgt_* earliest=-24h
| stats count AS events latest(_time) AS last_seen BY host, sourcetype
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Fortinet%'
GROUP BY logsourceid
LAST 24 HOURS
```

## Acceptance checks

- [ ] Both allowed and denied traffic appear (action / DeviceAction has several values).
- [ ] SentBytes / ReceivedBytes are populated on session-end logs.
- [ ] A failed SSL-VPN login on a test account is visible.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `CommonSecurityLog`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/network/fortigate`, `rules/network/generic`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (FortiGate syslog (key=value, abridged))

Synthetic example - all names and addresses are fictitious.

```
date=2026-11-20 time=09:31:07 devname="FGT-HQ" logid="0000000013" type="traffic" subtype="forward" srcip=10.20.5.44 srcport=51544
dstip=185.199.110.133 dstport=443 action="accept" policyid=12 service="HTTPS" sentbyte=1842211 rcvdbyte=9314
```

[← All log sources](../SOURCES.md)
