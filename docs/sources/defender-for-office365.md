# Microsoft Defender for Office 365 (email and URL telemetry)

**Category:** Email · **Priority:** P1 - onboard first

> Email is still the #1 initial-access vector. These tables tell you what was delivered, what was clicked, and whether post-delivery remediation (ZAP) actually worked.

## What to collect

| Event / table | Why it matters |
|---|---|
| EmailEvents | Every message with direction, verdict, delivery action and authentication (SPF/DKIM/DMARC) |
| EmailAttachmentInfo | Attachment names, types, hashes and verdicts |
| EmailUrlInfo | URLs in messages |
| EmailPostDeliveryEvents | ZAP and manual remediation results |
| UrlClickEvents | Safe Links clicks, including click-throughs past warnings |

## Configure the source

1. Requires Defender for Office 365 Plan 2 (or E5) for the advanced-hunting email tables.
2. Enable Safe Links click tracking and Safe Attachments; keep 'Do not let users click through' on for production.
3. Review tenant allow/block lists monthly - overrides are the main reason phish gets delivered.

## Noise to manage

- Inbound spam and bulk mail dominate EmailEvents; filter on ThreatTypes and DeliveryAction in detections, not at ingestion.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Microsoft Defender XDR / Graph integration for email alerts and events (EMAIL_TRANSACTION in UDM). Verify available ingestion labels for MDO email events in your tenant; alert-level integration is the most common. |
| Microsoft Sentinel | Microsoft Defender XDR connector: stream EmailEvents, EmailAttachmentInfo, EmailUrlInfo, EmailPostDeliveryEvents and UrlClickEvents. |
| Splunk | Splunk Add-on for Microsoft Security (alerts) plus Event Hubs streaming of the email advanced-hunting tables. |
| IBM QRadar | Microsoft 365 Defender DSM (alerts); advanced-hunting email tables via Azure Event Hubs. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| 1,000 mailboxes | 0.8 - 4 | 0.12 - 0.62 |

Average event size assumed: ~1800 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Sender | network.email.from | SenderFromAddress | src_user | Sender |
| Recipient | network.email.to | RecipientEmailAddress | recipient | Recipient |
| Verdict | security_result.category | ThreatTypes | signature | Threat Name |
| Delivery | security_result.action | DeliveryAction / DeliveryLocation | action | Outcome |
| Attachment | about.file.full_path / sha256 | FileName / SHA256 | file_name / file_hash | Filename / SHA256 Hash |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.event_type = "EMAIL_TRANSACTION"
$product = metadata.product_name
match:
  $product
outcome:
  $messages = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
```

**Microsoft Sentinel**

```kql
union withsource = Table EmailEvents, EmailAttachmentInfo, EmailUrlInfo, EmailPostDeliveryEvents, UrlClickEvents
| where TimeGenerated > ago(24h)
| summarize Events = count(), LastSeen = max(TimeGenerated) by Table
| order by Table asc
```

**Splunk**

```spl
index=* sourcetype="ms365:defender:*" (EmailDirection=* OR NetworkMessageId=*) earliest=-24h
| stats count AS events latest(_time) AS last_seen BY sourcetype
```

**IBM QRadar**

```sql
SELECT QIDNAME(qid) AS event_name, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Defender%' AND QIDNAME(qid) ILIKE '%mail%'
GROUP BY qid
LAST 24 HOURS
```

## Acceptance checks

- [ ] EmailEvents shows Inbound, Outbound and Intra-org directions.
- [ ] AuthenticationDetails contains SPF / DKIM / DMARC results.
- [ ] Sending a test EICAR-in-zip to a test mailbox produces a malware verdict.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `EmailEvents`, `EmailAttachmentInfo`, `EmailPostDeliveryEvents`, `UrlClickEvents`, `EmailUrlInfo`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/email/defender_o365`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (EmailEvents row (JSON, abridged))

Synthetic example - all names and addresses are fictitious.

```
{"Timestamp":"2026-11-20T08:41:17Z","SenderFromAddress":"billing@examp1e-payments.com","RecipientEmailAddress":"ap@example.com",
 "Subject":"Overdue invoice 4471","EmailDirection":"Inbound","ThreatTypes":"Phish","DeliveryAction":"Delivered",
 "DeliveryLocation":"Inbox/folder","AuthenticationDetails":"{\"SPF\":\"pass\",\"DKIM\":\"none\",\"DMARC\":\"none\"}"}
```

[← All log sources](../SOURCES.md)
