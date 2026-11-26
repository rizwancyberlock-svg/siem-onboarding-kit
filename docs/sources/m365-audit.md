# Microsoft 365 Unified Audit Log (Exchange, SharePoint, OneDrive, Teams, Purview DLP)

**Category:** SaaS / Collaboration · **Priority:** P1 - onboard first

> Business email compromise, mailbox forwarding, mass downloads, external sharing and DLP violations all live here. If the client uses Microsoft 365, this source is non-negotiable.

## What to collect

| Event / table | Why it matters |
|---|---|
| Exchange admin + mailbox audit | Inbox rules, Set-Mailbox forwarding, mailbox permissions, MailItemsAccessed (Audit Premium) |
| SharePoint / OneDrive | Downloads, deletions, sharing invitations, anonymous links |
| Teams | External access, chats, membership changes |
| Purview DLP | DlpRuleMatch events across workloads |
| Power Automate / Power Apps | Flow creation and changes (via Defender for Cloud Apps) |

## Configure the source

1. Verify unified audit logging is ON (Get-AdminAuditLogConfig | fl UnifiedAuditLogIngestionEnabled).
2. Mailbox auditing is on by default - confirm no mailbox has AuditEnabled = False or an audit bypass association.
3. MailItemsAccessed requires Purview Audit (Premium) / E5 - without it you cannot reliably investigate mailbox data theft.

## Noise to manage

- FileAccessed / FilePreviewed are high volume - keep them for investigation, alert only on aggregations.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Office 365 integration (Management Activity API feed), ingestion label OFFICE_365. |
| Microsoft Sentinel | Microsoft 365 (Office 365) connector for OfficeActivity (Exchange, SharePoint, Teams). Defender for Cloud Apps events arrive in CloudAppEvents through the Microsoft Defender XDR connector. |
| Splunk | Splunk Add-on for Microsoft Office 365 (Management Activity API), sourcetype o365:management:activity. |
| IBM QRadar | Microsoft Office 365 DSM with the Office 365 REST API protocol. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| 1,000 users | 1 - 6 | 0.13 - 0.78 |

Average event size assumed: ~1500 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| User | principal.user.userid | UserId | user | username |
| Operation | metadata.product_event_type | Operation | action / command | Event Name |
| Workload | metadata.product_name | OfficeWorkload | vendor_product | Log Source |
| Client IP | principal.ip | ClientIP | src | sourceip |
| Object | target.resource.name / target.file.full_path | OfficeObjectId / SourceFileName | object / file_name | Object Name |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.log_type = "OFFICE_365"
$workload = metadata.product_name
match:
  $workload
outcome:
  $events = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
order:
  $events desc
```

**Microsoft Sentinel**

```kql
OfficeActivity
| where TimeGenerated > ago(24h)
| summarize Events = count(), Operations = dcount(Operation), LastSeen = max(TimeGenerated) by OfficeWorkload
| order by OfficeWorkload asc
```

**Splunk**

```spl
index=* sourcetype="o365:management:activity" earliest=-24h
| stats count AS events dc(Operation) AS operations latest(_time) AS last_seen BY Workload
```

**IBM QRadar**

```sql
SELECT QIDNAME(qid) AS event_name, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Office 365%'
GROUP BY qid
ORDER BY events DESC
LAST 24 HOURS
```

## Acceptance checks

- [ ] Exchange, SharePoint and OneDrive workloads all appear in the health query.
- [ ] Creating a test inbox rule shows up as New-InboxRule within ~30 minutes (the Management API has latency).
- [ ] MailItemsAccessed events exist if the tenant has Audit (Premium).

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `OfficeActivity`, `CloudAppEvents`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/cloud/m365`, `rules/email/defender_o365`, `rules/cloudapps/mdca`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (OfficeActivity record (JSON, abridged))

Synthetic example - all names and addresses are fictitious.

```
{"TimeGenerated":"2026-11-20T10:02:51Z","OfficeWorkload":"Exchange","Operation":"New-InboxRule","UserId":"m.lee@example.com",
 "ClientIP":"198.51.100.24:52144","Parameters":"[{\"Name\":\"DeleteMessage\",\"Value\":\"True\"},{\"Name\":\"SubjectContainsWords\",\"Value\":\"invoice;payment\"}]"}
```

[← All log sources](../SOURCES.md)
