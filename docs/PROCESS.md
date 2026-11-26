# SIEM client onboarding process

A six-phase method for onboarding a new client (MSSP) or a new business unit (internal SOC). Every phase has a clear exit criterion, so "onboarded" means **detections working on validated data**, not just "logs arriving".

```mermaid
flowchart LR
  P0["0. Kickoff<br/>& scope"] --> P1["1. Inventory<br/>& prioritise"]
  P1 --> P2["2. Collect<br/>& transport"]
  P2 --> P3["3. Parse &<br/>validate"]
  P3 --> P4["4. Detect<br/>& tune"]
  P4 --> P5["5. Handover<br/>& operate"]
  P5 -. new sources .-> P1
```

| Phase | Typical duration | Exit criterion |
|---|---|---|
| 0. Kickoff & scope | 1 week | Signed scope, contacts, escalation matrix, access to the client's environment |
| 1. Inventory & prioritise | 1 week | Completed inventory, onboarding plan (`kit.py plan`) agreed with the client |
| 2. Collect & transport | 1-3 weeks | All P1 sources arriving, health checks green |
| 3. Parse & validate | 1-2 weeks | Field-level validation passed (acceptance checklist) for every source |
| 4. Detect & tune | 2-4 weeks | Detections enabled, 14-day tuning window done, false-positive rate agreed |
| 5. Handover & operate | 1 week + ongoing | Runbooks, dashboards and reporting live; monthly review scheduled |

---

## Phase 0: Kickoff & scope

**Goal:** agree what will be monitored, by whom, and how incidents are escalated.

- Run the [client questionnaire](../templates/client-questionnaire.md) in the kickoff workshop.
- Agree the **escalation matrix**: who is called at 3 a.m. for a P1, and who approves containment (isolating a host, disabling an account).
- Collect the client's crown jewels: Tier-0 systems, regulated data stores, key business apps.
- Agree data handling: retention, data residency, PII in logs and who may see it.

**Deliverables:** signed scope, RACI (below), escalation matrix, data-handling agreement.

## Phase 1: Inventory & prioritise

**Goal:** know every log source that matters and onboard them in the order that buys the most detection coverage per GB.

1. Fill in [`templates/log-source-inventory.csv`](../templates/log-source-inventory.csv) with the client.
2. Run the planner:
   ```bash
   python kit.py plan client-inventory.csv \
     --kql-dir ../sentinel-kql-detections/detections \
     --yaral-json ../open-yaral-detections/docs/rules.json \
     --client "Client name" --out client-plan.md
   ```
3. Review the plan with the client: the estimated EPS / GB per day, the onboarding order, which detections each source enables, and the best next sources to add later.
4. Size licences and storage from the **upper** estimate plus 30% headroom, then validate in a 7-day pilot.

**Rule of thumb for order:** identity (Entra ID / AD domain controllers), then EDR, then email and M365, then cloud control planes, then perimeter and DNS, then data-security sources (DAM, PAM, HSM, DLP).

## Phase 2: Collect & transport

**Goal:** reliable, complete, timely delivery of every P1 source.

- Follow each source guide in [`docs/sources/`](sources/) to configure it ("Configure the source" and "Ingest it" sections).
- Use TCP/TLS for syslog, agents with local buffering, and cloud-native pull (S3/SQS, Event Hubs, Pub/Sub) for cloud sources.
- Make sure every source keeps the **original client IP and hostname** (not a relay's).
- Run each source's **health check** query and save it to a "Log source health" dashboard.

**Exit:** every P1 source appears in its health check, with ingestion delay under 15 minutes.

## Phase 3: Parse & validate

**Goal:** the SIEM understands the data. Detections are only as good as field parsing.

For each source, work through its **acceptance checks** (bottom of each source guide) and the [acceptance checklist](../templates/acceptance-checklist.md):

- Key fields are populated (user, host, source IP, action, process command line...).
- Event types and outcomes are normalized (success / failure, allow / block).
- Timestamps are correct (time zone!) and ingestion delay is acceptable.
- A **known test event** (failed logon, test detection, test inbox rule) shows up with every field correct.

**Exit:** the acceptance checklist is signed off per source. Any parser gap is logged with an owner.

## Phase 4: Detect & tune

**Goal:** detections running with an agreed, sustainable alert volume.

1. Enable detections in **test / no-incident mode** first (SecOps: Live without alerting; Sentinel: incident creation off; Splunk: notable off).
2. Run each rule over 7-14 days of historical data and review every hit.
3. Tune with the rule's false-positive notes. Prefer allowlists (reference lists, watchlists, lookups) over editing logic.
4. Turn on alerting rule by rule, highest severity first.
5. Map enabled rules to ATT&CK (Navigator layer) and share the coverage view with the client.

**Exit:** agreed false-positive rate (a common target is under 30% false positives on High/Critical), and every alerting rule has a triage playbook.

## Phase 5: Handover & operate

**Goal:** the SOC can run it, and the client can see the value.

- Link each alerting rule to its playbook (see [soc-triage-playbooks](https://github.com/rizwancyberlock-svg/soc-triage-playbooks)).
- Dashboards: log source health, detection volume, incidents by severity, MTTD / MTTR.
- Monthly service review: coverage changes, top incidents, tuning done, recommended next log sources (re-run the planner).
- Quarterly: purple-team or atomic tests to prove the detections still fire.

---

## RACI

| Activity | MSSP / SOC | Client IT | Client security | Client management |
|---|---|---|---|---|
| Scope & escalation matrix | R | C | A | I |
| Log source inventory | R | C | A | I |
| Source configuration (audit policies, syslog, diagnostic settings) | C | R | A | I |
| Collector / connector setup | R | C | A | I |
| Parsing & field validation | R | C | A | I |
| Detection enablement & tuning | R | I | A | I |
| Incident response actions (containment) | R | C | A | I |
| Monthly service review | R | I | A | C |

R = responsible, A = accountable, C = consulted, I = informed.
