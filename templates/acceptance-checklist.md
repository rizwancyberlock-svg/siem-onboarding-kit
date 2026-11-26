# Log source acceptance checklist

Complete one copy per log source before enabling its detections. Each source guide (`docs/sources/<id>.md`) has source-specific checks at the bottom; this checklist covers what every source must pass.

**Client:** ____________  **Log source:** ____________  **Date:** ____________  **Validated by:** ____________

## Delivery
- [ ] All expected devices / accounts / subscriptions appear in the health-check query
- [ ] Ingestion delay (event time to SIEM time) is under 15 minutes at the 95th percentile
- [ ] Transport is reliable (TCP/TLS, agent buffering, or cloud pull) and survives a collector restart
- [ ] Volume over 7 days is within the planned range (`kit.py plan` estimate) - investigate if > 2x

## Parsing and normalization
- [ ] Timestamps are correct (time zone verified against a known event)
- [ ] User identity is populated and uses the same format as identity sources (UPN / sAMAccountName)
- [ ] Host and source IP are the real originating values (not a relay or load balancer)
- [ ] Outcome / action is normalized (success / failure, allow / block)
- [ ] Source-specific critical fields (command line, SQL text, URL, ResultType...) are populated
- [ ] Unparsed / "generic" events are under 5% of the source's volume

## Test events
- [ ] Generated a known test event (failed logon, test detection, test rule change) and found it with every key field correct
- [ ] The matching detection fired in test mode (where one exists)

## Detections
- [ ] Detections for this source enabled in test mode and reviewed over 7-14 days
- [ ] Tuning applied (allowlists / watchlists / reference lists) and documented
- [ ] Alerting enabled for agreed rules, each linked to a triage playbook

## Sign-off

| Role | Name | Date |
|---|---|---|
| SOC / MSSP engineer | | |
| Client technology owner | | |
| Client security owner | | |
