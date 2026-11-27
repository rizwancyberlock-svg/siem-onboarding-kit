<div align="center">

# 🧩 siem-onboarding-kit

### Onboard log sources into any SIEM the right way, and know exactly what detection coverage you get

**24 log-source guides · Google SecOps, Microsoft Sentinel, Splunk and QRadar · onboarding planner · process playbook and templates**

[![CI](https://github.com/rizwancyberlock-svg/siem-onboarding-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/rizwancyberlock-svg/siem-onboarding-kit/actions/workflows/ci.yml)
![Sources](https://img.shields.io/badge/log%20sources-24-blue)
![SIEMs](https://img.shields.io/badge/SIEMs-SecOps%20%7C%20Sentinel%20%7C%20Splunk%20%7C%20QRadar-purple)
![License](https://img.shields.io/badge/license-MIT-green)

[Log source catalog](docs/SOURCES.md) · [Onboarding process](docs/PROCESS.md) · [Planner](#the-onboarding-planner) · [Templates](templates/)

</div>

---

## Why

"Logs are flowing" is not the same as "we are protected". Onboarding goes wrong in the same ways over and over:

- the wrong events are collected (no command lines, no Kerberos events, no Data Access logs)
- a relay hides the real client IP
- parsing silently drops the fields detections need
- licences are sized from a guess
- nobody can say which detections a new source actually enables

This kit turns onboarding into an engineering process. For every common log source it tells you **what to collect, how to configure it, how to ingest it into four SIEMs, how to verify it, how big it will be, and which detections it unlocks**.

## What's inside

| Part | What you get |
|---|---|
| 📚 **[24 log-source guides](docs/SOURCES.md)** | What to collect and why, configuration steps, noise to manage, ingestion for **Google SecOps / Sentinel / Splunk / QRadar**, sizing, field mapping (UDM / ASIM / CIM / QRadar), health-check queries in all four languages, acceptance checks and a synthetic sample event |
| 🧮 **Onboarding planner** (`kit.py plan`) | Inventory in, plan out: EPS and GB/day, onboarding order by detection value, the exact detections enabled in both libraries, ATT&CK coverage, enrichment prerequisites and the best next sources to add |
| 🗺️ **[Process playbook](docs/PROCESS.md)** | Six phases with exit criteria, from kickoff to operations, plus a RACI |
| 📋 **[Templates](templates/)** | Client questionnaire, log-source inventory, per-source acceptance checklist |

### Log sources covered

**Identity:** Windows Security Event Log · Microsoft Entra ID · PAM (CyberArk, ARCON)
**Endpoint:** Microsoft Defender for Endpoint · Sysmon · CrowdStrike Falcon · SentinelOne · Linux (syslog + auditd)
**Email & SaaS:** Microsoft 365 Unified Audit Log · Defender for Office 365 · Defender XDR alerts (Cloud Apps, Identity, Cloud) · GitHub audit log
**Infrastructure:** VMware ESXi and vCenter
**Network & web:** FortiGate · Cisco ASA/FTD · other firewalls and proxies via CEF · DNS (Windows DNS, Umbrella, Infoblox) · WAFs (F5, FortiWeb, Haltdos, Azure WAF)
**Cloud:** Azure (Activity + Key Vault, Storage, SQL, DevOps) · AWS CloudTrail · Google Cloud Audit Logs
**Data security:** IBM Guardium DAM · HSM / key management (Thales Luna, CipherTrust) · DLP (Purview, Symantec, Forcepoint, Netskope)

## The onboarding planner

```bash
git clone https://github.com/rizwancyberlock-svg/siem-onboarding-kit
git clone https://github.com/rizwancyberlock-svg/sentinel-kql-detections
git clone https://github.com/rizwancyberlock-svg/open-yaral-detections
cd siem-onboarding-kit

python kit.py plan examples/contoso-inventory.csv \
  --kql-dir ../sentinel-kql-detections/detections \
  --yaral-json ../open-yaral-detections/docs/rules.json \
  --client "Contoso" --out contoso-plan.md
```

Example output for a fictitious 2,500-user hybrid enterprise ([full report](examples/contoso-plan.md)):

| Metric | Value |
|---|---|
| Log sources | 14 |
| Estimated volume | 573 - 3,878 EPS · 37 - 288 GB/day |
| Microsoft Sentinel detections enabled | 205 / 208 |
| Google SecOps detections enabled | 259 / 312 |
| MITRE ATT&CK techniques covered | 196 |
| Best next source | WAF: +6 techniques, +23 SecOps rules |

The planner reads the real rule libraries, so the counts update automatically as rules are added:
- **Sentinel:** the tables each query uses.
- **SecOps:** each rule's area.

Python 3.11+, standard library only.

## Other commands

```bash
python kit.py validate              # check every sources/*.toml profile
python kit.py docs                  # regenerate docs/sources/*.md and docs/SOURCES.md
python kit.py export-kql out/       # export Sentinel health checks for validation
python -m unittest discover -s tests -v
```

## Quality gates (CI)

- Every profile is schema-validated, and must cover all four SIEMs.
- Every **Sentinel health-check query** is validated against the real Sentinel schemas with Microsoft's KQL analyzer.
- Integration tests confirm that **every rule** in both detection libraries maps to a log-source profile, so no detection is silently left out of planning.
- Generated docs must match the profiles.
- Sample events are synthetic: documentation IP ranges and example domains only.

## Add a log source

1. Copy `sources/linux.toml` to `sources/<your-source>.toml` and fill in every section.
2. Run `python kit.py validate`, then `python kit.py docs`, then the tests.
3. Open a PR. CI validates the Sentinel health check automatically.

> Sizing figures are **rules of thumb** from typical deployments, meant for early planning. Always confirm with a 7-day pilot before committing licences or storage. SIEM product names and ingestion labels change over time; each guide notes where to verify them.

## Related projects

| Repo | Role |
|---|---|
| [sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections) | 208 validated Microsoft Sentinel detections |
| [open-yaral-detections](https://github.com/rizwancyberlock-svg/open-yaral-detections) | 312 Google SecOps (YARA-L) detections |
| [soc-triage-playbooks](https://github.com/rizwancyberlock-svg/soc-triage-playbooks) | What to do when the detections fire |
| [rosetta-siem](https://github.com/rizwancyberlock-svg/rosetta-siem) | Translate rules between YARA-L, KQL, SPL and AQL |

---

Built and maintained by **Rizwan Ahmed** · [LinkedIn](https://www.linkedin.com/in/rizwan-ahmed-cdc/) · MIT licensed
