# Microsoft Entra ID (sign-in, audit, ID Protection)

**Category:** Identity · **Priority:** P1 - onboard first

> Identity is the new perimeter: password spraying, MFA fatigue, token theft, consent phishing, role assignments and federation backdoors are all only visible here.

## What to collect

| Event / table | Why it matters |
|---|---|
| SignInLogs | Interactive user sign-ins |
| NonInteractiveUserSignInLogs | Token refreshes and background sign-ins (token replay hunting) |
| ServicePrincipalSignInLogs / ManagedIdentitySignInLogs | Workload identity sign-ins |
| AuditLogs | Directory changes: roles, apps, consent, CA policies, domains, users, groups |
| RiskyUsers / UserRiskEvents | ID Protection detections (requires Entra ID P2) |

## Configure the source

1. Create an Entra diagnostic setting (Entra admin center > Monitoring > Diagnostic settings) that sends all the categories above to your Log Analytics workspace / Event Hub.
2. Licensing: sign-in logs need Entra ID P1/P2; ID Protection risk events need P2.
3. Retain at least 90 days; many investigations start weeks after the initial access.
4. Block legacy authentication with Conditional Access - the detections then become clean signals instead of noise.

## Noise to manage

- NonInteractiveUserSignInLogs is large; keep it, but don't alert on it directly - use it for correlation and hunting.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Azure AD / Entra integration via Azure Event Hubs (diagnostic setting to an Event Hub, SecOps feed of type Azure Event Hub). Ingestion labels: AZURE_AD (sign-ins) and AZURE_AD_AUDIT (audit). |
| Microsoft Sentinel | Microsoft Entra ID data connector (diagnostic settings): SigninLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs, AuditLogs; Microsoft Entra ID Protection connector for AADUserRiskEvents / AADRiskyUsers. |
| Splunk | Splunk Add-on for Microsoft Cloud Services (Event Hub input) or Splunk Add-on for Microsoft Azure (Graph API inputs for sign-ins and directory audits). |
| IBM QRadar | Microsoft Azure Platform DSM with the Microsoft Azure Event Hubs protocol (sign-in and audit categories). |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| 1,000 users (interactive + audit) | 0.5 - 3 | 0.19 - 1.17 |
| 1,000 users (incl. non-interactive) | 2 - 12 | 0.78 - 4.67 |

Average event size assumed: ~4500 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| User | target.user.userid / principal.user.userid | UserPrincipalName | user | username |
| Source IP | principal.ip | IPAddress | src | sourceip |
| Result code | security_result.description / action | ResultType ("0" = success) | action / signature_id | Event Name / Outcome |
| Application | target.application | AppDisplayName | app | Application |
| Location | principal.location.country_or_region | Location | src_country | Source Geographic Location |
| Audit operation | metadata.product_event_type | OperationName | command / action | Event Name |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.product_name = /azure ad|entra/ nocase
$type = metadata.event_type
match:
  $type
outcome:
  $events = count(metadata.id)
  $users = count_distinct(target.user.userid)
  $last_seen = max(metadata.event_timestamp.seconds)
order:
  $events desc
```

**Microsoft Sentinel**

```kql
union withsource = Table SigninLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, AuditLogs, AADUserRiskEvents
| where TimeGenerated > ago(24h)
| summarize Events = count(), LastSeen = max(TimeGenerated) by Table
| order by Table asc
```

**Splunk**

```spl
index=* (sourcetype="azure:aad:signin" OR sourcetype="azure:aad:audit" OR sourcetype="mscs:azure:eventhub") earliest=-24h
| stats count AS events latest(_time) AS last_seen BY sourcetype
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, QIDNAME(qid) AS event_name, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Azure%'
GROUP BY logsourceid, qid
ORDER BY events DESC
LAST 24 HOURS
```

## Acceptance checks

- [ ] SigninLogs contains both successes (ResultType 0) and failures, and Location is populated.
- [ ] AuditLogs shows 'Add member to role' events when you test a PIM activation.
- [ ] AADUserRiskEvents receives data (needs P2) - otherwise token-theft detections stay silent.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `SigninLogs`, `AuditLogs`, `AADServicePrincipalSignInLogs`, `AADUserRiskEvents`, `AADNonInteractiveUserSignInLogs`, `AADManagedIdentitySignInLogs`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/cloud/entra_id`, `rules/identity`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (SigninLogs record (JSON, abridged))

Synthetic example - all names and addresses are fictitious.

```
{"TimeGenerated":"2026-11-20T03:12:09Z","UserPrincipalName":"r.patel@example.com","IPAddress":"203.0.113.77","ResultType":"50126",
 "ResultDescription":"Invalid username or password.","AppDisplayName":"Office 365 Exchange Online","ClientAppUsed":"Browser",
 "Location":"NL","ConditionalAccessStatus":"notApplied","IsInteractive":true}
```

[← All log sources](../SOURCES.md)
