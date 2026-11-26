# Linux servers (syslog auth + auditd)

**Category:** Endpoint · **Priority:** P2 - high value

> Linux runs most internet-facing services and cloud workloads. Authentication logs catch brute force and sudo abuse; auditd execve records catch reverse shells, persistence and crypto miners.

## What to collect

| Event / table | Why it matters |
|---|---|
| auth / authpriv (syslog) | sshd logins, sudo, su, useradd / usermod |
| auditd execve | Command execution with arguments |
| auditd file watches | /etc/passwd, /etc/shadow, /etc/sudoers, ~/.ssh/authorized_keys, cron directories, systemd unit directories |
| kernel / modules | insmod / modprobe |

## Configure the source

1. Forward auth and authpriv at minimum (rsyslog: auth,authpriv.* @@collector:514).
2. Deploy a curated auditd ruleset (for example the Florian Roth / Neo23x0 auditd rules) with -a always,exit -F arch=b64 -S execve for command visibility.
3. Send auditd through audisp-syslog or a collector agent rather than shipping raw audit.log files.
4. On cloud VMs, prefer the EDR agent (Defender for Endpoint on Linux, CrowdStrike) for process telemetry and keep syslog for authentication.

## Noise to manage

- execve from monitoring agents and cron every minute - exclude by auid / exe in the auditd rules.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Bindplane agent or syslog to the SecOps forwarder. Ingestion labels: LINUX for syslog auth, AUDITD for auditd. |
| Microsoft Sentinel | Azure Monitor Agent with a Syslog Data Collection Rule (auth, authpriv, cron facilities) into the Syslog table; auditd via the AMA Syslog path or a custom table. Defender for Endpoint on Linux covers process telemetry in DeviceProcessEvents. |
| Splunk | Universal Forwarder with the Splunk Add-on for Unix and Linux (sourcetypes linux_secure, linux_audit). |
| IBM QRadar | Linux OS DSM via syslog; auditd via the Linux OS DSM (audit) or Universal DSM. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| server (auth only) | 0.2 - 2 | 0.01 - 0.06 |
| server (auth + auditd execve) | 2 - 20 | 0.06 - 0.60 |

Average event size assumed: ~350 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Host | principal.hostname | Computer / HostName | host | Hostname |
| User | principal.user.userid / target.user.userid | parsed from SyslogMessage | user | username |
| Process | target.process.command_line | SyslogMessage (COMMAND=) | process | Command |
| Source IP (ssh) | principal.ip | parsed from SyslogMessage | src | sourceip |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
(metadata.log_type = "LINUX" or metadata.log_type = "AUDITD")
$host = principal.hostname
match:
  $host
outcome:
  $events = count(metadata.id)
  $last_seen = max(metadata.event_timestamp.seconds)
order:
  $last_seen asc
```

**Microsoft Sentinel**

```kql
Syslog
| where TimeGenerated > ago(24h)
| summarize Events = count(), Facilities = make_set(Facility), LastSeen = max(TimeGenerated) by Computer
| order by LastSeen asc
```

**Splunk**

```spl
index=* (sourcetype=linux_secure OR sourcetype=linux_audit) earliest=-24h
| stats count AS events values(sourcetype) AS sourcetypes latest(_time) AS last_seen BY host
| sort last_seen
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Linux%'
GROUP BY logsourceid
ORDER BY last_seen ASC
LAST 24 HOURS
```

## Acceptance checks

- [ ] A failed ssh login on a test host appears with the source IP parsed.
- [ ] sudo commands show COMMAND= with the full command.
- [ ] auditd execve events include the full argument list (a0, a1, ...) or a reconstructed command line.

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `Syslog`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/linux`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (syslog (authpriv))

Synthetic example - all names and addresses are fictitious.

```
Nov 20 09:22:41 web-03 sshd[1832]: Failed password for invalid user oracle from 203.0.113.9 port 51522 ssh2
Nov 20 09:25:02 web-03 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash -i
```

[← All log sources](../SOURCES.md)
