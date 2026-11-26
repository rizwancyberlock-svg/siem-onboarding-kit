# Google Cloud Audit Logs

**Category:** Cloud · **Priority:** P2 - high value

> Admin Activity and Data Access audit logs for every GCP project: IAM grants, service-account keys, logging sinks, firewall rules and public buckets.

## What to collect

| Event / table | Why it matters |
|---|---|
| Admin Activity | Always on, free - all configuration changes |
| Data Access (selected services) | IAM Credentials (token generation), Cloud Storage on sensitive buckets, BigQuery |
| Policy Denied | Calls denied by VPC Service Controls / org policies |

## Configure the source

1. Create an ORGANIZATION-level aggregated log sink to Pub/Sub (filter on cloudaudit.googleapis.com) so new projects are covered automatically.
2. Enable Data Access logs for iamcredentials.googleapis.com and storage.googleapis.com on sensitive projects.
3. Google SecOps customers can use the native Google Cloud log ingestion (direct ingestion) instead of Pub/Sub plumbing.

## Noise to manage

- Data Access logs for all services at org level - very expensive; scope them.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Native Google Cloud ingestion (direct) or Pub/Sub, ingestion label GCP_CLOUDAUDIT. |
| Microsoft Sentinel | Google Cloud Platform Audit Logs connector (Pub/Sub, workload identity) into GCPAuditLogs. |
| Splunk | Splunk Add-on for Google Cloud Platform (Pub/Sub input), sourcetype google:gcp:pubsub:message. |
| IBM QRadar | Google Cloud Platform audit logs DSM via the Google Cloud Pub/Sub protocol. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| project (Admin Activity) | 0.1 - 2 | 0.01 - 0.26 |
| project (incl. selected Data Access) | 2 - 30 | 0.26 - 3.89 |

Average event size assumed: ~1500 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Method | metadata.product_event_type | MethodName | protoPayload.methodName | Event Name |
| Principal | principal.user.userid | PrincipalEmail | user | username |
| Caller IP | principal.ip | RequestMetadata.callerIp | src | sourceip |
| Resource | target.resource.name | GCPResourceName | object | Object Name |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.log_type = "GCP_CLOUDAUDIT"
$service = metadata.product_name
match:
  $service
outcome:
  $events = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
```

**Microsoft Sentinel**

```kql
GCPAuditLogs
| where TimeGenerated > ago(24h)
| summarize Events = count(), Services = dcount(ServiceName), LastSeen = max(TimeGenerated) by ProjectId
| order by LastSeen asc
```

**Splunk**

```spl
index=* sourcetype="google:gcp:pubsub:message" earliest=-24h
| stats count AS events latest(_time) AS last_seen BY data.resource.labels.project_id
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Google%'
GROUP BY logsourceid
LAST 24 HOURS
```

## Acceptance checks

- [ ] Every project in the organization appears in the health query.
- [ ] SetIamPolicy events contain the policy delta in Request / ServiceData.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `GCPAuditLogs`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/cloud/gcp`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (Cloud Audit Log entry (JSON, abridged))

Synthetic example - all names and addresses are fictitious.

```
{"protoPayload":{"methodName":"google.iam.admin.v1.CreateServiceAccountKey","authenticationInfo":{"principalEmail":"dev@example.com"},
 "requestMetadata":{"callerIp":"203.0.113.33"},"resourceName":"projects/-/serviceAccounts/ci-runner@prod-1.iam.gserviceaccount.com"}}
```

[← All log sources](../SOURCES.md)
