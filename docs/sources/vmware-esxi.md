# VMware ESXi and vCenter

**Category:** Infrastructure · **Priority:** P1 - onboard first

> Hypervisors run no EDR, and one compromised ESXi host encrypts every VM on it. ESXi and vCenter logs are the only way to see SSH being enabled, VMs being mass powered-off and lockdown mode being disabled before hypervisor ransomware runs.

## What to collect

| Event / table | Why it matters |
|---|---|
| hostd / vobd | SSH and ESXi Shell enable/disable, lockdown mode changes, VM power operations, user logins |
| shell.log | Every command typed in the ESXi Shell or over SSH (esxcli, vim-cmd) |
| auth (sshd) | SSH logins and failures to the host |
| vCenter events and tasks | Logins, permission and role changes, host configuration changes, SSO changes |

## Configure the source

1. On every host set a remote syslog target over TCP or TLS: esxcli system syslog config set --loghost='tcp://collector.example.com:514', then esxcli network firewall ruleset set -r syslog -e true and esxcli system syslog reload.
2. Apply the setting through host profiles or vCenter (Syslog.global.logHost) so new hosts inherit it.
3. Forward vCenter events (vCenter Server Appliance syslog forwarding) for logins, roles and task history.
4. Keep ESXi local logs on persistent storage (scratch location) so shell.log survives a reboot.

## Noise to manage

- vpxa and hostd info-level messages are verbose. Keep warning and higher from vpxa, but never drop shell.log, auth or the hostd messages about SSH, lockdown and power operations.

## Ingest it

| SIEM | How |
|---|---|
| Google SecOps | Syslog to the SecOps forwarder or Bindplane agent. Ingestion labels: VMWARE_ESX for hosts and VMWARE_VCENTER for vCenter. |
| Microsoft Sentinel | Syslog to an Azure Monitor Agent collector (Linux) with a Data Collection Rule into the Syslog table. The VMware ESXi solution in the Content hub adds parsers and workbooks. |
| Splunk | Syslog to a Splunk Connect for Syslog / heavy forwarder with the Splunk Add-on for VMware ESXi Logs (sourcetypes vmware:esxlog:*), and the vCenter add-on for vCenter events. |
| IBM QRadar | VMware ESXi DSM via syslog for hosts; VMware vCenter events via the VMware vCloud / vSphere protocol or syslog. |

## Sizing (rule of thumb - measure during the pilot)

| Per | EPS | GB / day |
|---|---|---|
| ESXi host | 2 - 30 | 0.07 - 1.04 |
| vCenter server | 1 - 10 | 0.03 - 0.35 |

Average event size assumed: ~400 bytes.

## Field mapping

| Concept | SecOps UDM | Sentinel | Splunk CIM | QRadar |
|---|---|---|---|---|
| Host | principal.hostname | Computer / HostName | host | Hostname |
| Message | metadata.description | SyslogMessage | _raw / message | Payload |
| Shell command | target.process.command_line | SyslogMessage (shell) | command | Command |
| User | principal.user.userid | parsed from SyslogMessage | user | username |
| Source IP | principal.ip | parsed from SyslogMessage | src | sourceip |

## Health checks

Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.

**Google SecOps**

```
(metadata.log_type = "VMWARE_ESX" or metadata.log_type = "VMWARE_VCENTER")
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
| where ProcessName in~ ("hostd", "vobd", "shell", "vpxa", "Hostd", "sshd") or SyslogMessage has "esx"
| summarize Events = count(), Processes = make_set(ProcessName, 10), LastSeen = max(TimeGenerated) by Computer
| order by LastSeen asc
```

**Splunk**

```spl
index=* sourcetype=vmware:esxlog:* earliest=-24h
| stats count AS events values(sourcetype) AS sourcetypes latest(_time) AS last_seen BY host
| sort last_seen
```

**IBM QRadar**

```sql
SELECT LOGSOURCENAME(logsourceid) AS log_source, COUNT(*) AS events, MAX(starttime) AS last_seen
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%VMware%'
GROUP BY logsourceid
ORDER BY last_seen ASC
LAST 24 HOURS
```

## Acceptance checks

- [ ] Every ESXi host and vCenter appears in the health check.
- [ ] Enabling and disabling SSH on a test host produces the hostd/vobd message in the SIEM within minutes.
- [ ] A command typed in the ESXi Shell appears from shell.log with the full command line.
- [ ] Host time is NTP-synchronised (ESXi clocks drift and break correlation).

## Detections this source unlocks

- **Microsoft Sentinel** ([sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections)): rules using `Syslog`
- **Google SecOps** ([open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections)): rules under `rules/virtualization/esxi`

Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.

## Sample event (syslog (hostd / shell))

Synthetic example - all names and addresses are fictitious.

```
2026-11-20T02:14:07.511Z esx-01.example.com Hostd: info hostd[2099] [Originator@6876 sub=Vimsvc.ha-eventmgr] Event 412 : SSH access has been enabled
2026-11-20T02:15:31.004Z esx-01.example.com shell[3311]: [root]: vim-cmd vmsvc/power.off 12
```

[← All log sources](../SOURCES.md)
