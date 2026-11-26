# Client onboarding questionnaire

Use this in the kickoff workshop. The answers feed the log-source inventory and the onboarding plan.

## 1. Organization
- [ ] Number of employees / user accounts, and number of locations
- [ ] Industry and regulations in scope (PCI DSS, HIPAA, GDPR, SOX, local regulators)
- [ ] Data residency or retention requirements for security logs
- [ ] Business hours and time zones (for off-hours detections)

## 2. Identity
- [ ] Directory: on-prem AD, Entra ID, hybrid? Number of domain controllers?
- [ ] Other IdPs (Okta, Ping, Google Workspace)?
- [ ] MFA method(s) and coverage; Conditional Access in use?
- [ ] Entra ID licence level (P1 / P2) - P2 enables ID Protection detections
- [ ] PAM solution (CyberArk, ARCON, BeyondTrust, Delinea)? Jump hosts / PSM subnets?
- [ ] Naming conventions for admin and service accounts (e.g. adm-*, svc_*)

## 3. Endpoints and servers
- [ ] Number of workstations / servers per OS
- [ ] EDR product and licence (MDE P2, CrowdStrike, SentinelOne)? Full telemetry export available?
- [ ] Sysmon deployed? Which configuration?
- [ ] Windows audit policy managed by GPO? Command-line auditing enabled?
- [ ] Linux distributions; auditd in use?

## 4. Email and collaboration
- [ ] Microsoft 365 / Google Workspace? Licence (E3 / E5)?
- [ ] Email security: Defender for Office 365 (P1/P2), Proofpoint, Mimecast?
- [ ] Purview Audit (Premium) for MailItemsAccessed?
- [ ] DLP product and channels covered (email, endpoint, web, cloud)

## 5. Network
- [ ] Firewalls (vendor, model, count, HA pairs) at perimeter and internal
- [ ] Web proxy / secure web gateway; DNS security (Umbrella, Infoblox, Zscaler)
- [ ] VPN / remote access solution
- [ ] WAFs and internet-facing applications (count, criticality)

## 6. Cloud
- [ ] Azure: number of subscriptions, management groups, Azure Policy usage
- [ ] AWS: number of accounts, AWS Organizations, existing organization trail?
- [ ] GCP: projects, organization-level log sink?
- [ ] Defender for Cloud / GuardDuty / Security Command Center enabled?

## 7. Data security and crypto
- [ ] Databases holding regulated data (type, count); DAM (Guardium, Imperva)?
- [ ] HSMs / key managers (Thales Luna, CipherTrust, AWS CloudHSM, Azure Key Vault Managed HSM)
- [ ] Certificate authority (AD CS) - Tier-0 asset

## 8. Operations
- [ ] Existing SIEM / log platform (migration?) and retention today
- [ ] Ticketing / ITSM tool for incident hand-off
- [ ] Contacts for each technology owner (who configures firewall syslog, GPOs, diagnostic settings)
- [ ] Change windows and approval process
- [ ] Escalation contacts and authority for containment (isolate host, disable account, block IP)
