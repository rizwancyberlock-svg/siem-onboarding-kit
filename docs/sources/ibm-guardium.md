# IBM Guardium Data Protection (Database Activity Monitoring)

**Category:** Data security · **Priority:** P2 - high value

> Sees the SQL that network tools never will: bulk reads of sensitive tables, privilege grants, destructive statements, OS-command execution from the database, and application accounts used from interactive tools.

## What to collect

| Event / table | Why it matters |
|---|---|
| Policy violations (alerts) | Rule name, severity, DB user, client IP, SQL |
| Session / SQL activity (scoped) | Full SQL for sensitive objects and privileged users only |
| Failed logins and exceptions | Database authentication failures, SQL errors |
| Guardium system events | S-TAP down, policy uninstalled, audit configuration changes |

## Configure the source

1. Build a Guardium policy with: (1) access rules for sensitive object groups and privileged users that LOG FULL DETAILS, (2) exception rules for failed logins, (3) alerting rules for DDL/DCL, xp_cmdshell and mass selects.
2. Configure remote syslog (Setup > Tools and Views > Alerters / Remote Log, or 'store remotelog' CLI) in CEF or LEEF to the collector.
3. Do NOT forward all database traffic - scope to sensitive data and privileged activity, or the SIEM bill will exceed the Guardium bill.
4. Monitor S-TAP health: a stopped S-TAP silently ends all database visibility.

## Noise to manage

- Application service accounts running thousands of identical SELECTs - summarize in Guardium (reports) instead of forwarding each statement.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Syslog (CEF/LEEF) via Bindplane with the Guardium parser (verify the Guardium ingestion label in supported log types; a custom parser is often needed for full SQL fields - see open-yaral-detections docs/FIELD_MAPPING.md). |
| Microsoft Sentinel | Syslog / CEF via AMA into CommonSecurityLog or Syslog; parse with a KQL function (DeviceProduct contains 'Guardium'). |
| Splunk | IBM Guardium App / TA for Splunk via syslog. |
| IBM QRadar | IBM Guardium DSM (native LEEF integration) - the smoothest path; Guardium and QRadar integrate out of the box. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| database server (scoped policy) | 1 - 30 | 0.08 - 2.33 |
| database server (full SQL logging) | 50 - 2000 | 3.89 - 155.52 |

Average event size assumed: ~900 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| DB user | principal.user.userid | parsed: DBUser | user | username |
| Client IP / program | principal.ip / labels["Source Program"] | parsed: ClientIP / SourceProgram | src / app | sourceip / Application |
| SQL / verb | labels["SQL"] / labels["SQL Verb"] | parsed: SQL / Verb | query / command | SQL / Verb |
| Object | target.resource.name | parsed: ObjectName | object | Object Name |
| Policy rule | security_result.rule_name | parsed: RuleName | signature | Event Name |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.product_name = /guardium/ nocase
$server = target.hostname
match:
  $server
outcome:
  $events = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
order:
  $last_seen asc
```

**Microsoft Sentinel**

```kql
CommonSecurityLog
| where TimeGenerated > ago(24h)
| where DeviceProduct has "Guardium" or DeviceVendor has "IBM"
| summarize Events = count(), Rules = dcount(Activity), LastSeen = max(TimeGenerated) by Computer, DeviceProduct
```

**Splunk**

```spl
index=* sourcetype=*guardium* earliest=-24h
| stats count AS events latest(_time) AS last_seen BY host
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, QIDNAME(qid) AS event_name, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Guardium%'
GROUP BY logsourceid, qid
ORDER BY events DESC
LAST 24 HOURS
```

## Acceptance checks

- [ ] Every monitored database server appears (no silent S-TAP).
- [ ] Policy violation events carry the SQL text and DB user.
- [ ] A test 'GRANT ... TO' on a lab database produces an alert in the SIEM.

## Detections this source unlocks

- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/database/guardium`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (Guardium policy violation (LEEF, abridged))

Synthetic example - all names and addresses are fictitious.

```
LEEF:1.0|IBM|Guardium|11.5|Policy Violation|ruleDesc=Bulk select on PII|usrName=app_crm|src=10.40.2.15|dst=10.40.9.20|dbName=CRMPROD|
srcProgram=SQL Developer|sqlString=SELECT * FROM CUSTOMERS|severity=HIGH
```

[← All log sources](../SOURCES.md)
