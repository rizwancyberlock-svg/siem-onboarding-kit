# Microsoft Azure (Activity Log + resource logs: Key Vault, Storage, SQL, DevOps)

**Category:** Cloud · **Priority:** P1 - onboard first

> The Azure control plane (role assignments, key listing, run commands, exports, logging changes) plus data-plane logs for the services attackers target: Key Vault secrets, storage blobs, SQL and CI/CD.

## What to collect

| Event / table | Why it matters |
|---|---|
| Activity Log (all categories) | Every control-plane operation per subscription |
| Key Vault AuditEvent | Secret / key / certificate reads, denied requests |
| Storage StorageRead / Write / Delete | Blob access, anonymous reads, mass deletion |
| SQL auditing (SQLSecurityAuditEvents) | Logins, statements, rows affected |
| Azure DevOps auditing | Pipelines, service connections, policy bypass |

## Configure the source

1. Assign the built-in Azure Policy initiative that deploys diagnostic settings at scale (Activity Log to the workspace at management-group level; resource logs per service).
2. Key Vault and Storage diagnostic settings are NOT on by default - enable them on every production resource.
3. SQL: enable server-level auditing to Log Analytics.
4. Azure DevOps: enable auditing streams to Azure Monitor / Event Hub.

## Noise to manage

- Storage transaction logs on very busy accounts (data lakes) - collect write/delete always, read only for sensitive accounts.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Azure Event Hub feeds: Activity Log (AZURE_ACTIVITY), Key Vault, Storage and SQL diagnostics via their Azure parsers; Azure DevOps via its audit stream. |
| Microsoft Sentinel | Azure Activity connector (AzureActivity); diagnostic settings for Key Vault and SQL (AzureDiagnostics), Storage (StorageBlobLogs), Azure DevOps (AzureDevOpsAuditing). |
| Splunk | Splunk Add-on for Microsoft Cloud Services (Event Hubs: mscs:azure:eventhub) mapped to CIM Change / Authentication. |
| IBM QRadar | Microsoft Azure Platform DSM via the Azure Event Hubs protocol. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| subscription (Activity Log) | 0.3 - 5 | 0.05 - 0.86 |
| Key Vault (busy) | 1 - 20 | 0.17 - 3.46 |
| storage account (with read logs) | 5 - 200 | 0.86 - 34.56 |

Average event size assumed: ~2000 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Operation | metadata.product_event_type | OperationNameValue | action / object_category | Event Name |
| Caller | principal.user.userid | Caller | user | username |
| Caller IP | principal.ip | CallerIpAddress | src | sourceip |
| Resource | target.resource.name | _ResourceId | object | Object Name |
| Status | security_result.action | ActivityStatusValue | status | Outcome |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.log_type = "AZURE_ACTIVITY"
$operation_provider = metadata.product_name
match:
  $operation_provider
outcome:
  $events = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
```

**Microsoft Sentinel**

```kql
union withsource = Table AzureActivity, StorageBlobLogs, AzureDevOpsAuditing,
    (AzureDiagnostics | where ResourceProvider in ("MICROSOFT.KEYVAULT", "MICROSOFT.SQL"))
| where TimeGenerated > ago(24h)
| summarize Events = count(), LastSeen = max(TimeGenerated) by Table
| order by Table asc
```

**Splunk**

```spl
index=* sourcetype=mscs:azure:eventhub earliest=-24h
| stats count AS events latest(_time) AS last_seen BY category
```

**IBM QRadar**

```sql
SELECT QIDNAME(qid) AS operation, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Azure%'
GROUP BY qid
ORDER BY events DESC
LAST 24 HOURS
```

## Acceptance checks

- [ ] Every subscription appears in AzureActivity (SubscriptionId) - check against the subscription inventory.
- [ ] Key Vault AuditEvent arrives for every production vault.
- [ ] Properties_d.requestbody is present on write operations (several detections parse it).

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `AzureActivity`, `AzureDiagnostics`, `StorageBlobLogs`, `AzureDevOpsAuditing`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/cloud/azure`, `rules/database/azure_sql`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (AzureActivity record (JSON, abridged))

Synthetic example - all names and addresses are fictitious.

```
{"TimeGenerated":"2026-11-20T01:03:44Z","OperationNameValue":"MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION","ActivityStatusValue":"Success",
 "Caller":"j.doe@example.com","CallerIpAddress":"203.0.113.15","_ResourceId":"/subscriptions/.../storageAccounts/prodfinance01"}
```

[← All log sources](../SOURCES.md)
