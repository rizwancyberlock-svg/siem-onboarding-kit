# Other firewalls and proxies via CEF (Palo Alto, Check Point, Sophos, Zscaler, Squid...)

**Category:** Network · **Priority:** P2 - high value

> Any NGFW or proxy that can emit CEF lands in the same normalized shape, which unlocks the vendor-neutral network detections: scans, sweeps, egress probing, cleartext protocols, large transfers, threat-intel matches and web exploit patterns.

## What to collect

| Event / table | Why it matters |
|---|---|
| Traffic / session logs | Source, destination, port, action, bytes |
| Threat logs | IPS, AV, URL / DNS security verdicts |
| URL / proxy logs | RequestURL, user agent, category (proxies, web gateways) |
| System / config logs | Admin logins and policy changes |

## Configure the source

1. Configure the device's syslog profile for CEF over TCP to the collector (Palo Alto: Device > Server Profiles > Syslog with the CEF custom format; Check Point: Log Exporter in CEF).
2. Log session end with byte counts (session start alone has no bytes).
3. Include URL and user-agent fields on proxy / URL-filtering logs - web detections depend on them.

## Noise to manage

- Session-start AND session-end logging doubles volume and double-counts bytes - prefer session end only.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Syslog to Bindplane / SecOps forwarder with the vendor-specific ingestion label (e.g. PAN_FIREWALL, CHECKPOINT_FIREWALL, ZSCALER_WEBPROXY) - use the native parser rather than generic CEF when one exists. |
| Microsoft Sentinel | Common Event Format (CEF) via AMA connector into CommonSecurityLog (vendor connectors such as 'Palo Alto Networks via AMA' use the same table). |
| Splunk | Vendor add-ons (Splunk Add-on for Palo Alto Networks, Check Point, Zscaler) mapping to CIM Network_Traffic and Web. |
| IBM QRadar | Vendor DSM (Palo Alto PA Series, Check Point, Zscaler NSS) via syslog / LEEF. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| firewall per 1,000 users (all sessions) | 150 - 1500 | 8.42 - 84.24 |
| web proxy per 1,000 users | 50 - 400 | 2.81 - 22.46 |

Average event size assumed: ~650 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Source / destination IP | principal.ip / target.ip | SourceIP / DestinationIP | src / dest | sourceip / destinationip |
| Port / protocol | target.port / network.ip_protocol | DestinationPort / Protocol | dest_port / transport | destinationport / protocol |
| Action | security_result.action | DeviceAction | action | Event Name |
| URL / user agent | target.url / network.http.user_agent | RequestURL / RequestClientApplication | url / http_user_agent | URL / User Agent |
| Bytes | network.sent_bytes / received_bytes | SentBytes / ReceivedBytes | bytes_out / bytes_in | BytesSent / BytesReceived |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.event_type = "NETWORK_CONNECTION"
$product = metadata.product_name
match:
  $product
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
| summarize Events = count(), WithBytes = countif(SentBytes > 0), WithUrl = countif(isnotempty(RequestURL)), LastSeen = max(TimeGenerated) by DeviceVendor, DeviceProduct
| order by Events desc
```

**Splunk**

```spl
| tstats count latest(_time) AS last_seen FROM datamodel=Network_Traffic WHERE earliest=-24h BY All_Traffic.vendor_product
```

**IBM QRadar**

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS source_type, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE CATEGORYNAME(category) ILIKE '%Firewall%'
GROUP BY devicetype
ORDER BY events DESC
LAST 24 HOURS
```

## Acceptance checks

- [ ] DeviceAction values are normalized (allow / deny / drop) - several network rules filter on them.
- [ ] SentBytes is populated, otherwise exfiltration and anomaly rules see zero.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `CommonSecurityLog`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/network/generic`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (CEF (abridged))

Synthetic example - all names and addresses are fictitious.

```
CEF:0|Palo Alto Networks|PAN-OS|11.1|end|TRAFFIC|1|src=10.20.5.44 dst=93.184.216.34 spt=50322 dpt=21 proto=TCP act=allow out=48213 in=1022 app=ftp
```

[← All log sources](../SOURCES.md)
