# AWS CloudTrail (+ GuardDuty, S3 data events)

**Category:** Cloud · **Priority:** P1 - onboard first

> The control-plane audit trail for every AWS account: IAM changes, access keys, logging tampering, public buckets, snapshot sharing, crypto-mining launches and enumeration with stolen keys.

## What to collect

| Event / table | Why it matters |
|---|---|
| Management events (read + write) | All API calls across all regions |
| S3 data events (sensitive buckets) | GetObject / PutObject / DeleteObject - needed for data-theft and cloud-ransomware detection |
| GuardDuty findings | AWS-native threat detections via EventBridge |

## Configure the source

1. Create an ORGANIZATION trail, multi-region, with log file validation, to a dedicated log-archive account's S3 bucket (protect it with an SCP and bucket policy).
2. Add SQS notifications on the bucket so the SIEM pulls new objects instead of listing the bucket.
3. Enable S3 data events only for sensitive buckets - for all buckets the cost explodes.
4. Enable GuardDuty organization-wide.

## Noise to manage

- Describe* / List* / Get* calls from monitoring and CSPM tools - keep them (enumeration detection needs reads), but exclude those roles in rules.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Amazon S3 (via SQS) feed of the CloudTrail bucket, ingestion label AWS_CLOUDTRAIL; GuardDuty via its own feed (GUARDDUTY). |
| Microsoft Sentinel | Amazon Web Services S3 connector (SQS-based) into AWSCloudTrail; GuardDuty into AWSGuardDuty. |
| Splunk | Splunk Add-on for AWS (SQS-based S3 input), sourcetype aws:cloudtrail; GuardDuty via aws:cloudwatch:guardduty. |
| IBM QRadar | Amazon AWS CloudTrail DSM with the Amazon AWS S3 REST API protocol (SQS). |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| AWS account (light use) | 0.5 - 3 | 0.07 - 0.41 |
| AWS account (busy production) | 5 - 50 | 0.69 - 6.91 |

Average event size assumed: ~1600 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| API call | metadata.product_event_type | EventName | eventName | Event Name |
| Identity | principal.user.userid | UserIdentityArn | user / userIdentity.arn | username |
| Source IP | principal.ip | SourceIpAddress | src | sourceip |
| Error | security_result.action / description | ErrorCode | errorCode | Outcome |
| Account / region | target.resource.attribute.cloud.project.name / cloud.region | RecipientAccountId / AWSRegion | recipientAccountId / awsRegion | Account / Region |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.log_type = "AWS_CLOUDTRAIL"
$account = target.resource.attribute.cloud.project.name
match:
  $account
outcome:
  $events = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
```

**Microsoft Sentinel**

```kql
AWSCloudTrail
| where TimeGenerated > ago(24h)
| summarize Events = count(), Regions = dcount(AWSRegion), Errors = countif(isnotempty(ErrorCode)), LastSeen = max(TimeGenerated) by RecipientAccountId
| order by LastSeen asc
```

**Splunk**

```spl
index=* sourcetype=aws:cloudtrail earliest=-24h
| stats count AS events dc(awsRegion) AS regions latest(_time) AS last_seen BY recipientAccountId
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%CloudTrail%'
GROUP BY logsourceid
LAST 24 HOURS
```

## Acceptance checks

- [ ] Every AWS account in the organization appears in the health query.
- [ ] Events from all active regions arrive (attackers like unused regions).
- [ ] Ingestion delay is under ~15 minutes (CloudTrail itself delivers in ~5 min).

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `AWSCloudTrail`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/cloud/aws`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (CloudTrail record (JSON, abridged))

Synthetic example - all names and addresses are fictitious.

```
{"eventTime":"2026-11-20T02:14:55Z","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","awsRegion":"eu-west-1",
 "sourceIPAddress":"198.51.100.200","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/ci-deploy"},
 "requestParameters":{"name":"org-trail"},"recipientAccountId":"111122223333"}
```

[← All log sources](../SOURCES.md)
