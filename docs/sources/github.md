# GitHub (Enterprise / Organization audit log)

**Category:** Email & SaaS · **Priority:** P2 - high value

> Source code and the secrets inside it are prime targets. The audit log shows repositories made public, mass cloning, new deploy keys and tokens, new members, and secret scanning being disabled. None of this is visible in endpoint or network logs.

## What to collect

| Event / table | Why it matters |
|---|---|
| Audit log (organization / enterprise) | repo.access (visibility), org.add_member, deploy and public key creation, personal access token events, policy changes |
| Git events (enterprise audit log streaming) | git.clone, git.push, repo.download_zip, used to detect mass cloning |
| Secret scanning and push protection alerts | Secrets committed to repositories, and bypasses of push protection |

## Configure the source

1. GitHub Enterprise Cloud: enable audit log streaming (Settings → Audit log → Log streaming) to Amazon S3, Azure Event Hubs, Google Cloud Storage, Splunk or Datadog. Include Git events.
2. Organizations without Enterprise: poll the organization audit-log REST API with a GitHub App or fine-grained token (read-only, audit log scope).
3. Enable source IP disclosure for the enterprise so audit events carry actor IPs.
4. Connect GitHub to Defender for Cloud Apps if you use Microsoft Sentinel or Defender XDR.

## Noise to manage

- git.clone by CI runners is high volume. Keep it, because mass-clone detection depends on it, but exclude known automation identities in rules rather than at collection.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Audit log streaming to a GCS or S3 bucket, then a SecOps feed from that bucket. Ingestion label: GITHUB. |
| Microsoft Sentinel | Defender for Cloud Apps GitHub connector (CloudAppEvents), or the GitHub data connector from the Content hub (audit log polling into a custom table). |
| Splunk | Audit log streaming directly to Splunk HEC, or the Splunk Add-on for GitHub. |
| IBM QRadar | Universal Cloud REST API protocol polling the audit-log API, or log streaming to S3 collected with the Amazon AWS S3 REST API protocol, parsed by a custom or Universal DSM. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| organization (per 100 developers) | 0.1 - 2 | 0.01 - 0.16 |

Average event size assumed: ~900 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Action | metadata.product_event_type | ActionType | action | QIDNAME / EventName |
| Actor | principal.user.userid | AccountDisplayName | user | username |
| Repository | target.resource.name | ObjectName | repo | Repository (custom) |
| Source IP | principal.ip | IPAddress | src | sourceip |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
metadata.log_type = "GITHUB"
$action = metadata.product_event_type
match:
  $action
outcome:
  $events = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
order:
  $events desc
```

**Microsoft Sentinel**

```kql
CloudAppEvents
| where TimeGenerated > ago(24h) and Application has "GitHub"
| summarize Events = count(), Actions = dcount(ActionType), LastSeen = max(TimeGenerated) by Application
```

**Splunk**

```spl
index=* sourcetype=github:* earliest=-24h
| stats count AS events dc(action) AS actions latest(_time) AS last_seen BY sourcetype
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCENAME(logsourceid) ILIKE '%github%'
GROUP BY logsourceid
LAST 24 HOURS
```

## Acceptance checks

- [ ] Changing a test repository's visibility produces a repo.access event with the actor and IP.
- [ ] Git clone events arrive (enterprise streaming with Git events enabled).
- [ ] Actor IPs are populated (source IP disclosure enabled).

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `CloudAppEvents`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/devops/github`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (JSON (audit log streaming))

Synthetic example - all names and addresses are fictitious.

```
{"action":"repo.access","actor":"jdoe","repo":"example-org/payments-api","visibility":"public","actor_ip":"198.51.100.24","@timestamp":1795500000000}
```

[← All log sources](../SOURCES.md)
