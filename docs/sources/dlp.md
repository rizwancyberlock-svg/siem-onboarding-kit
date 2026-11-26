# Data Loss Prevention (Microsoft Purview, Symantec, Forcepoint, Netskope)

**Category:** Data security · **Priority:** P2 - high value

> DLP incidents show sensitive data leaving through email, web uploads, USB, print and personal cloud storage - and repeated overrides show insiders deliberately working around controls.

## What to collect

| Event / table | Why it matters |
|---|---|
| DLP incidents / rule matches | Policy, severity, channel, user, destination, matched data types |
| User overrides / justifications | Business-justification overrides of blocks |
| Policy changes | Policies disabled, deleted or switched to monitor-only |

## Configure the source

1. Purview: DLP events are in the Unified Audit Log (DlpRuleMatch) - onboard m365-audit first; Endpoint DLP events also appear in Defender XDR.
2. Symantec DLP: Enforce server > System > Servers > syslog response rules on incidents (CEF).
3. Forcepoint / Netskope: SIEM export (CEF over syslog or API).
4. Send incident metadata, not the matched content itself - never forward the sensitive data into the SIEM.

## Noise to manage

- Low-severity informational policies (e.g. 'external email' tips) - forward medium and above.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Purview via the Office 365 feed (OFFICE_365); Symantec / Forcepoint / Netskope via syslog or API with their parsers (verify ingestion labels). |
| Microsoft Sentinel | Purview: Microsoft 365 connector (OfficeActivity, DlpRuleMatch) and Defender XDR; third-party DLP via CEF into CommonSecurityLog. |
| Splunk | Vendor add-ons (Symantec DLP, Forcepoint, Netskope) and the Office 365 add-on, CIM DLP data model. |
| IBM QRadar | Symantec DLP DSM, Forcepoint DSM, Netskope DSM; Purview via the Office 365 DSM. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| 1,000 users (incidents) | 0.005 - 0.2 | 0.00 - 0.03 |

Average event size assumed: ~2000 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| User | principal.user.userid | UserId / SourceUserName | user | username |
| Policy / rule | security_result.rule_name | PolicyName / Activity | signature | Event Name |
| Severity | security_result.severity | Severity / LogSeverity | severity | Severity |
| Destination | network.email.to / target.url / target.hostname | Recipients / RequestURL | recipient / dest | Destination |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.product_name = /dlp|data loss|purview|forcepoint|netskope/ nocase
$product = metadata.product_name
match:
  $product
outcome:
  $incidents = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
```

**Microsoft Sentinel**

```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation in ("DlpRuleMatch", "DLPRuleMatch", "DlpRuleUndo")
| summarize Matches = count(), Users = dcount(UserId), LastSeen = max(TimeGenerated) by OfficeWorkload
```

**Splunk**

```spl
| tstats count latest(_time) AS last_seen FROM datamodel=DLP WHERE earliest=-7d BY DLP_Incidents.vendor_product
```

**IBM QRadar**

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS source_type, COUNT(*) AS incidents, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%DLP%' OR LOGSOURCETYPENAME(devicetype) ILIKE '%Forcepoint%' OR LOGSOURCETYPENAME(devicetype) ILIKE '%Netskope%'
GROUP BY devicetype
LAST 7 DAYS
```

## Acceptance checks

- [ ] Incidents carry the user identity in the same format as identity logs (UPN), so correlation works.
- [ ] Matched content is NOT present in the SIEM events (privacy and compliance).

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `OfficeActivity`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/dlp`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (DLP incident (CEF, abridged))

Synthetic example - all names and addresses are fictitious.

```
CEF:0|Symantec|DLP|16.0|incident|PCI DSS - Card numbers to personal email|8|suser=f.ali@example.com duser=f.ali.home@gmail.com act=Blocked cs1=Email cs1Label=Channel
```

[← All log sources](../SOURCES.md)
