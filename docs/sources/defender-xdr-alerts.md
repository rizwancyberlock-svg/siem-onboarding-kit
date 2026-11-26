# Microsoft Defender XDR alerts (Cloud Apps, Identity, Cloud, Endpoint)

**Category:** Security alerts · **Priority:** P2 - high value

> Brings Microsoft's own detections - Defender for Identity (DCSync, forged tickets), Defender for Cloud (workload threats), Defender for Cloud Apps (SaaS anomalies) - into the SOC queue next to your custom rules, plus CloudAppEvents and LDAP query telemetry for your own detections.

## What to collect

| Event / table | Why it matters |
|---|---|
| SecurityAlert / AlertInfo / AlertEvidence | Alerts from all Defender products with entities |
| CloudAppEvents | Defender for Cloud Apps activity across connected SaaS apps |
| IdentityLogonEvents / IdentityQueryEvents / IdentityDirectoryEvents | Defender for Identity telemetry from domain controllers |

## Configure the source

1. Install Defender for Identity sensors on every DC, AD FS and AD CS server.
2. Connect apps in Defender for Cloud Apps (App connectors for Microsoft 365, Salesforce, Google Workspace, etc.).
3. Enable Defender for Cloud plans on subscriptions (Servers, Storage, Key Vault, Containers, SQL, Resource Manager).
4. In Sentinel decide once: Microsoft incident creation rules OR the Defender XDR incident integration - not both, or you get duplicates.

## Noise to manage

- Informational and low alerts from Defender for Cloud recommendations - forward High/Medium only.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Microsoft Graph security API / Defender XDR alerts integration (ingests alerts from all Defender products). Verify ingestion labels in your tenant's supported log types. |
| Microsoft Sentinel | Microsoft Defender XDR connector (incidents, alerts, CloudAppEvents, Identity* tables) and the Microsoft Defender for Cloud connector (SecurityAlert). |
| Splunk | Splunk Add-on for Microsoft Security (Graph security API alerts and incidents). |
| IBM QRadar | Microsoft 365 Defender DSM and Microsoft Defender for Cloud (Azure Security Center) via Event Hubs. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| 1,000 users (alerts + CloudAppEvents) | 0.3 - 3 | 0.08 - 0.78 |

Average event size assumed: ~3000 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Alert name | security_result.rule_name / summary | AlertName / Title | signature | Event Name |
| Severity | security_result.severity | AlertSeverity / Severity | severity | Severity |
| Product | metadata.product_name | ProductName / ServiceSource | vendor_product | Log Source Type |
| Entity | principal.hostname / principal.user.userid | CompromisedEntity / AlertEvidence | dest / user | Hostname / username |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.vendor_name = "Microsoft"
security_result.severity != "UNKNOWN_SEVERITY"
$product = metadata.product_name
match:
  $product
outcome:
  $alerts = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
order:
  $alerts desc
```

**Microsoft Sentinel**

```kql
SecurityAlert
| where TimeGenerated > ago(7d)
| summarize Alerts = count(), High = countif(AlertSeverity == "High"), LastSeen = max(TimeGenerated) by ProductName
| order by Alerts desc
```

**Splunk**

```spl
index=* sourcetype="ms365:defender:incident:alerts" earliest=-7d
| stats count AS alerts latest(_time) AS last_seen BY serviceSource
```

**IBM QRadar**

```sql
SELECT QIDNAME(qid) AS alert, COUNT(*) AS alerts, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Defender%'
GROUP BY qid
ORDER BY alerts DESC
LAST 7 DAYS
```

## Acceptance checks

- [ ] Each Defender product you license appears in the 7-day health query (silence usually means the connector is off, not that you are safe).
- [ ] IdentityQueryEvents contains LDAP queries if Defender for Identity sensors are healthy.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `SecurityAlert`, `AlertInfo`, `AlertEvidence`, `CloudAppEvents`, `IdentityQueryEvents`, `IdentityLogonEvents`, `IdentityDirectoryEvents`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/cloudapps/mdca`, `rules/defender/cloud`, `rules/defender/identity`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (SecurityAlert record (JSON, abridged))

Synthetic example - all names and addresses are fictitious.

```
{"TimeGenerated":"2026-11-20T11:30:02Z","ProductName":"Microsoft Defender for Identity","AlertName":"Suspected DCSync attack (replication of directory services)",
 "AlertSeverity":"High","CompromisedEntity":"WS-0142","Tactics":"CredentialAccess"}
```

[← All log sources](../SOURCES.md)
