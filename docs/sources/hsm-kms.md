# HSM and key management (Thales Luna Network HSM, Thales CipherTrust Manager)

**Category:** Data security · **Priority:** P2 - high value

> Signing, TLS, payment and database-encryption keys live here. Partition login failures, key export / wrap, partition deletion, zeroize and audit changes are rare, high-impact events that almost nobody monitors.

## What to collect

| Event / table | Why it matters |
|---|---|
| Luna audit log | Partition / role logins (C_Login), key generation, wrap / unwrap / export, partition create / delete, zeroize, audit config changes |
| Luna appliance syslog | Admin (lunash) logins, NTLS client registration, service events |
| CipherTrust Manager audit | Admin logins, key create / destroy / export, user and group changes, syslog configuration |

## Configure the source

1. Luna: 'audit config' to select event categories (access, key management, admin) and 'syslog remotehost add' to forward over TCP; keep signed audit logs on the HSM for forensic integrity.
2. CipherTrust Manager: Admin settings > Syslog connection to the collector (CEF / RFC5424).
3. Synchronize HSM time with NTP - HSM audit timestamps are used as evidence.
4. Document the expected clients (NTLS registered clients) so unknown-client alerts are meaningful.

## Noise to manage

- High-volume crypto operations (sign / encrypt) from application clients - log them on the HSM, forward only failures and administrative operations.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Syslog via Bindplane; Luna and CipherTrust usually need a custom parser (map fields as described in open-yaral-detections docs/FIELD_MAPPING.md). |
| Microsoft Sentinel | Syslog via AMA into Syslog (Luna) or CEF into CommonSecurityLog (CipherTrust Manager), with a KQL parser function. |
| Splunk | Syslog inputs with custom sourcetypes (thales:luna, thales:ciphertrust) and field extractions. |
| IBM QRadar | Universal DSM with custom properties, or vendor-supplied DSM where available. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| HSM appliance / CipherTrust node (admin + failures) | 0.05 - 2 | 0.00 - 0.07 |

Average event size assumed: ~400 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Client / admin | principal.ip / principal.user.userid | parsed: client / user | src / user | sourceip / username |
| Partition / key | target.resource.name | parsed: partition / key label | object | Object Name |
| Operation | metadata.product_event_type / description | parsed: operation | action | Event Name |
| Result | security_result.action | parsed: result code (CKR_*) | result | Outcome |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.product_name = /luna|ciphertrust|keysecure/ nocase
$product = metadata.product_name
match:
  $product
outcome:
  $events = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
```

**Microsoft Sentinel**

```kql
Syslog
| where TimeGenerated > ago(24h)
| where ProcessName has_any ("luna", "hsm", "ciphertrust", "keysecure") or SyslogMessage has_any ("C_Login", "CKR_", "partition", "ciphertrust")
| summarize Events = count(), LastSeen = max(TimeGenerated) by Computer, ProcessName
```

**Splunk**

```spl
index=* (sourcetype="thales:luna" OR sourcetype="thales:ciphertrust") earliest=-24h
| stats count AS events latest(_time) AS last_seen BY host, sourcetype
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCENAME(logsourceid) ILIKE '%luna%' OR LOGSOURCENAME(logsourceid) ILIKE '%ciphertrust%'
GROUP BY logsourceid
LAST 24 HOURS
```

## Acceptance checks

- [ ] A deliberate wrong partition PIN on a lab client produces a login-failure event with the client IP.
- [ ] Audit configuration changes on the HSM are themselves logged and forwarded.

## Detections this source unlocks

- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/hsm/thales_luna`, `rules/hsm/ciphertrust`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (Luna HSM audit via syslog (abridged))

Synthetic example - all names and addresses are fictitious.

```
Nov 20 10:12:44 luna-hsm-01 hsm_audit: client=10.30.4.18 partition=PAYMENTS role=CryptoOfficer op=C_Login result=CKR_PIN_INCORRECT
```

[← All log sources](../SOURCES.md)
