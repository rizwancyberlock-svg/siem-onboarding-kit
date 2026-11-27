# Onboarding plan - Contoso

| Metric | Value |
|---|---|
| Log sources | 14 |
| Estimated volume | 573 - 3,878 EPS · 37.4 - 288.0 GB/day |
| Sentinel detections enabled | 205 / 208 |
| Google SecOps detections enabled | 259 / 312 |
| MITRE ATT&CK techniques covered | 196 |

## Sizing by source

| Source | Unit | Count | EPS | GB/day |
|---|---|---:|---:|---:|
| Windows Security Event Log | domain controller | 4 | 40.0 - 600.0 | 4.15 - 62.21 |
| Windows Security Event Log | member server | 150 | 75.0 - 750.0 | 7.78 - 77.76 |
| Microsoft Defender for Endpoint (Defender XDR raw data) | device (Device* tables streamed) | 2600 | 260.0 - 1,300.0 | 17.97 - 89.86 |
| Microsoft Entra ID (sign-in, audit, ID Protection) | 1,000 users (interactive + audit) | 2.5 | 1.2 - 7.5 | 0.49 - 2.92 |
| Microsoft 365 Unified Audit Log (Exchange, SharePoint, OneDrive, Teams, Purview DLP) | 1,000 users | 2.5 | 2.5 - 15.0 | 0.32 - 1.94 |
| Microsoft Defender for Office 365 (email and URL telemetry) | 1,000 mailboxes | 2.5 | 2.0 - 10.0 | 0.31 - 1.56 |
| Microsoft Defender XDR alerts (Cloud Apps, Identity, Cloud, Endpoint) | 1,000 users (alerts + CloudAppEvents) | 2.5 | 0.8 - 7.5 | 0.19 - 1.94 |
| Fortinet FortiGate firewall | firewall per 1,000 users (utm + denied only) | 2.5 | 25.0 - 300.0 | 1.19 - 14.26 |
| DNS (Windows DNS, Cisco Umbrella, Infoblox, Zscaler) | 1,000 users (query logs) | 2.5 | 150.0 - 625.0 | 3.89 - 16.20 |
| Microsoft Azure (Activity Log + resource logs: Key Vault, Storage, SQL, DevOps) | subscription (Activity Log) | 6 | 1.8 - 30.0 | 0.31 - 5.18 |
| AWS CloudTrail (+ GuardDuty, S3 data events) | AWS account (light use) | 3 | 1.5 - 9.0 | 0.21 - 1.24 |
| Linux servers (syslog auth + auditd) | server (auth only) | 40 | 8.0 - 80.0 | 0.24 - 2.42 |
| Privileged Access Management (CyberArk, ARCON) | vault / PAM server | 2 | 1.0 - 20.0 | 0.05 - 1.04 |
| IBM Guardium Data Protection (Database Activity Monitoring) | database server (scoped policy) | 4 | 4.0 - 120.0 | 0.31 - 9.33 |
| HSM and key management (Thales Luna Network HSM, Thales CipherTrust Manager) | HSM appliance / CipherTrust node (admin + failures) | 2 | 0.1 - 4.0 | 0.00 - 0.14 |

Rule-of-thumb estimates. Validate with a 7-day pilot before committing licence or storage.

## Onboarding order

Priority first, then by how many detections each source enables on its own.

1. **Microsoft Defender for Endpoint (Defender XDR raw data)** (P1 - onboard first, enables 144 detections) - guide: `docs/sources/defender-for-endpoint.md`
2. **Windows Security Event Log** (P1 - onboard first, enables 105 detections) - guide: `docs/sources/windows-security.md`
3. **Microsoft Azure (Activity Log + resource logs: Key Vault, Storage, SQL, DevOps)** (P1 - onboard first, enables 63 detections) - guide: `docs/sources/azure.md`
4. **Microsoft Entra ID (sign-in, audit, ID Protection)** (P1 - onboard first, enables 61 detections) - guide: `docs/sources/entra-id.md`
5. **Microsoft 365 Unified Audit Log (Exchange, SharePoint, OneDrive, Teams, Purview DLP)** (P1 - onboard first, enables 39 detections) - guide: `docs/sources/m365-audit.md`
6. **AWS CloudTrail (+ GuardDuty, S3 data events)** (P1 - onboard first, enables 36 detections) - guide: `docs/sources/aws-cloudtrail.md`
7. **Fortinet FortiGate firewall** (P1 - onboard first, enables 36 detections) - guide: `docs/sources/fortigate.md`
8. **DNS (Windows DNS, Cisco Umbrella, Infoblox, Zscaler)** (P1 - onboard first, enables 25 detections) - guide: `docs/sources/dns.md`
9. **Microsoft Defender for Office 365 (email and URL telemetry)** (P1 - onboard first, enables 17 detections) - guide: `docs/sources/defender-for-office365.md`
10. **Privileged Access Management (CyberArk, ARCON)** (P1 - onboard first, enables 11 detections) - guide: `docs/sources/pam.md`
11. **Linux servers (syslog auth + auditd)** (P2 - high value, enables 24 detections) - guide: `docs/sources/linux.md`
12. **Microsoft Defender XDR alerts (Cloud Apps, Identity, Cloud, Endpoint)** (P2 - high value, enables 20 detections) - guide: `docs/sources/defender-xdr-alerts.md`
13. **IBM Guardium Data Protection (Database Activity Monitoring)** (P2 - high value, enables 12 detections) - guide: `docs/sources/ibm-guardium.md`
14. **HSM and key management (Thales Luna Network HSM, Thales CipherTrust Manager)** (P2 - high value, enables 9 detections) - guide: `docs/sources/hsm-kms.md`

## Enrichment prerequisites (Sentinel)

| Enrichment | Rules that use it |
|---|---:|
| UEBA (enable User and Entity Behavior Analytics) | 2 |
| Threat intelligence indicators (TI connectors / TAXII) | 3 |
| Sentinel watchlists (e.g. VIPUsers, SensitiveSites) | 2 |

## Best next log sources

Ranked by additional ATT&CK techniques they would unlock with the current detection libraries.

| Source | + techniques | + Sentinel rules | + SecOps rules |
|---|---:|---:|---:|
| Web Application Firewalls (F5 ASM, FortiWeb, Haltdos, Azure Application Gateway / Front Door WAF) | 6 | 0 | 23 |
| Google Cloud Audit Logs | 0 | 3 | 8 |
| Data Loss Prevention (Microsoft Purview, Symantec, Forcepoint, Netskope) | 0 | 0 | 8 |
| Cisco ASA / Firepower Threat Defense | 0 | 0 | 4 |
| CrowdStrike Falcon (detections, audit, optional FDR telemetry) | 0 | 0 | 3 |

## Detections enabled

<details><summary>Sentinel (205)</summary>

- AD CS - Certificate issued with a requester-supplied SAN (ESC1)
- AD CS - Certificate template or CA security settings changed
- AWS - Admin policy attached, access key created for another user, or role trust changed
- AWS - Bedrock model access enabled or invocation logging probed (LLMjacking)
- AWS - Bulk retrieval of Secrets Manager / SSM secrets
- AWS - Burst of EC2 instance launches (possible cryptojacking)
- AWS - CloudTrail, GuardDuty or Config logging disabled
- AWS - EBS/RDS snapshot or AMI shared externally
- AWS - KMS key scheduled for deletion or disabled
- AWS - Permission enumeration (AccessDenied on many APIs)
- AWS - Root account activity or console login without MFA
- AWS - S3 Block Public Access removed or bucket made public
- AWS - Security group opened to 0.0.0.0/0 on admin or database ports
- Active Directory - AS-REP issued without Kerberos pre-authentication
- Active Directory - Kerberos delegation attribute modified (RBCD / constrained delegation)
- Azure - AI service keys listed or model deployment created by a new caller
- Azure - AKS cluster admin credentials retrieved
- Azure - Access keys or connection strings listed across several services
- Azure - Anonymous reads from blob storage
- Azure - App Service / Function publishing credentials or app settings read
- Azure - Automation runbook, Logic App or Function code changed
- Azure - Burst of VM creation or GPU VM sizes (possible cryptojacking)
- Azure - Burst of authorization failures across many operations
- Azure - Burst of denied Key Vault requests
- Azure - Caller performs sensitive operations it has never used before
- Azure - Compute resources created outside business hours by a user
- Azure - Container registry admin credentials listed or token created
- Azure - DDoS attack mitigation started on a public IP
- Azure - Data Factory / Synapse pipeline or linked service created by a user
- Azure - Database export or disk/snapshot SAS export
- Azure - Diagnostic setting deleted
- Azure - Federated credential added to a user-assigned managed identity
- Azure - Global Administrator elevated to User Access Administrator at root
- Azure - Key Vault deleted, purged or its access policy changed
- Azure - Key Vault secrets read by a caller never seen on that vault
- Azure - Mass blob deletion or overwrite (cloud ransomware)
- Azure - Mass blob download by one identity
- Azure - Mass deletion of resources by one caller
- Azure - NSG rule allows SSH/RDP/WinRM from any source
- Azure - RBAC role assignment created
- Azure - Resource lock deleted
- Azure - SQL auditing, threat protection or encryption disabled
- Azure - SQL server firewall rule opened to the internet
- Azure - Storage account or container opened to anonymous public access
- Azure - VM Run Command executed
- Azure DevOps - Pipeline, service connection or secret variables changed
- Database - Burst of failed Azure SQL logins
- Database - Destructive or privilege-changing SQL statements
- Database - Interactive database access outside business hours
- Database - Large data read from Azure SQL (possible table dump)
- Defender XDR - Alerts from three or more Defender products for the same user or device
- Defender for Cloud - AI workload threat (jailbreak, prompt injection, sensitive data exposure)
- Defender for Cloud - High severity workload alert
- Defender for Cloud - Protection plan disabled on a subscription
- Defender for Cloud Apps - Admin or sensitive activity from an anonymous proxy
- Defender for Cloud Apps - File upload to a personal or unsanctioned cloud app
- Defender for Cloud Apps - Mass download from a cloud app
- Defender for Cloud Apps - OAuth app reading many mailboxes or files
- Defender for Endpoint - Access to an unsanctioned (shadow IT) app blocked
- Defender for Endpoint - High severity alert still open after one hour
- Defender for Identity - Domain compromise technique detected
- Defender for Identity - LDAP reconnaissance typical of BloodHound / SharpHound
- Defender for Office 365 - External sender using an executive's display name
- Defender for Office 365 - Inbound email with a high-risk attachment type
- Defender for Office 365 - Inbound mail failing DMARC delivered while claiming your domain
- Defender for Office 365 - Internal user sending phish or malware
- Defender for Office 365 - Malware attachment delivered
- Defender for Office 365 - Phishing email delivered to the inbox
- Defender for Office 365 - User clicked through to a malicious URL
- Defender for Office 365 - User sending unusually high volume of external email
- Defender for Office 365 - Zero-hour auto purge failed to remove a threat
- Endpoint - Antivirus detection that was not remediated
- Endpoint - Backup or disk-image files deleted
- Endpoint - Beaconing (highly regular connections to one external host)
- Endpoint - Browser extension written by a non-browser process
- Endpoint - Burst of Attack Surface Reduction blocks on one device
- Endpoint - Consumer VPN or anonymizer client in use
- Endpoint - Critical registry persistence or defense-evasion key modified
- Endpoint - Cryptocurrency miner activity
- Endpoint - Dual-use / offensive tool executed
- Endpoint - File or process hash matches threat intelligence
- Endpoint - File permissions weakened or ownership taken
- Endpoint - Heavily obfuscated PowerShell or cmd command line
- Endpoint - Known vulnerable driver loaded (BYOVD)
- Endpoint - LOLBin making an outbound internet connection
- Endpoint - LSASS memory dump via command line
- Endpoint - Linux download piped to shell or executed from /tmp
- Endpoint - Linux reverse shell command line
- Endpoint - Many files copied to removable media
- Endpoint - Mass file deletion by one process
- Endpoint - Mass file renames by one process (possible ransomware encryption)
- Endpoint - Microsoft Defender tampering or exclusion added
- Endpoint - Non-browser process connecting to file-sharing, paste or tunnel services
- Endpoint - Office application spawned a shell or LOLBin
- Endpoint - Ransom note files written across many folders
- Endpoint - Rare executable seen on one device only (fleet prevalence)
- Endpoint - Rare process making an outbound internet connection
- Endpoint - Rclone or MEGA tooling used to copy data to cloud storage
- Endpoint - Remote thread or APC injection into a sensitive process
- Endpoint - Repeated crashes of the same application (possible exploitation)
- Endpoint - Run key pointing to a user-writable path or script host
- Endpoint - Security or backup service stopped or deleted
- Endpoint - Shadow copies or backups deleted (ransomware precursor)
- Endpoint - Software installed on a server or remote-access tool installed anywhere
- Endpoint - Suspicious process opening a handle to LSASS
- Endpoint - UAC bypass or service-account escalation to a SYSTEM shell
- Endpoint - USB mass storage mounted on a server or critical device
- Endpoint - Unsigned executable launched from a user-writable folder
- Endpoint - Unusually large print volume by one user
- Endpoint - WMI provider host spawned a shell (remote WMI execution)
- Endpoint - Web server or database engine spawned a shell
- Endpoint - Web server process wrote a script file (web shell drop)
- Endpoint - schtasks.exe creates a task running a script host or user-path binary
- Entra ID - Account used from 3+ different devices within an hour
- Entra ID - Application registered with a redirect URI or by a non-admin
- Entra ID - Brute force against a single account
- Entra ID - Brute force against an account followed by a successful sign-in
- Entra ID - Burst of failed self-service password reset attempts
- Entra ID - Burst of failed service principal sign-ins
- Entra ID - Cloud user created manually (not by HR / directory sync)
- Entra ID - Conditional Access policy created, changed or deleted
- Entra ID - Device code flow sign-in by a user
- Entra ID - Domain added, verified or federation settings changed
- Entra ID - Exchange Online / Outlook sign-in failures burst
- Entra ID - Federated credential added to an app or managed identity
- Entra ID - Guest user invited or added to a group
- Entra ID - High-risk application permission granted to a service principal
- Entra ID - MFA push fatigue (repeated MFA denials for one user)
- Entra ID - Member added to a role-assignable or security-sensitive group
- Entra ID - Multiple password resets or changes for one account
- Entra ID - New secret or certificate added to an application
- Entra ID - OAuth consent granted with high-risk permissions
- Entra ID - One account signing in from many IP addresses in an hour
- Entra ID - Password reset or MFA change for a privileged user
- Entra ID - Password spray from a single IP
- Entra ID - Privileged directory role assigned
- Entra ID - Privileged role activated outside business hours
- Entra ID - Repeated failed sign-ins for an admin account
- Entra ID - Service principal or AI agent accessing a new resource from a new IP
- Entra ID - Sign-in by a dormant account (no activity for 30+ days)
- Entra ID - Sign-in from an anonymizing service (Tor, anonymous VPN)
- Entra ID - Smart lockout triggered for many accounts
- Entra ID - Successful sign-in from a country never used by the account
- Entra ID - Successful sign-in from an IP that just password-sprayed
- Entra ID - Successful sign-in using legacy authentication
- Entra ID - Successful sign-ins from 3+ countries in one hour
- Entra ID - Token theft or session replay detected by ID Protection
- Entra ID - User confirmed at high risk by ID Protection
- Exchange Online - Bulk mail access (MailItemsAccessed)
- Exchange Online - Mailbox accessed by someone other than the owner
- Exchange Online - Mailbox auditing disabled or audit bypass set
- Exchange Online - Mailbox-level forwarding to an external address
- GitHub - Repository made public, sensitive access change, or mass clone
- Linux - Repeated sudo failures or sudo to an interactive root shell
- Microsoft 365 - Mass file download from SharePoint / OneDrive
- Microsoft 365 - Suspicious inbox rule (forward, redirect, delete or hide)
- Microsoft 365 - eDiscovery / content search created, run or exported
- Microsoft Purview - DLP policy match on email or files
- Network - Allowed cleartext protocol to the internet (Telnet, FTP, TFTP, rsh)
- Network - DNS resolution of a threat-intelligence domain
- Network - Firewall traffic to or from a threat-intelligence IP
- Network - Horizontal sweep of many hosts on one port
- Network - Inbound RDP, SMB or WinRM allowed from the internet
- Network - Internal host repeatedly blocked reaching many external destinations
- Network - Internal host resolves a domain never seen in the organization
- Network - Large outbound transfer to one external IP (firewall CEF)
- Network - Many NXDOMAIN responses (possible DGA malware)
- Network - Outbound traffic to countries outside the business footprint
- Network - Outbound traffic volume anomaly per host (time-series)
- Network - Possible DNS tunneling (many very long subdomains)
- Network - Single client generating an extreme DNS query volume
- Network - Unusually large ICMP volume from one host (possible tunneling)
- Network - Vertical port scan against one host
- PAM - Bulk privileged password retrieval from the vault
- PAM - Vault policy, safe permission or session recording change
- Power Automate - Flow created that sends data to external services
- SIEM health - Security log source went silent
- SharePoint - Mass access to files on sensitive sites
- SharePoint / OneDrive - Anonymous 'Anyone' link created
- SharePoint / OneDrive - Files shared with personal email domains
- SharePoint / OneDrive - Mass file deletion by one user
- Teams - External user opens a chat posing as IT or security
- VMware ESXi - Mass VM shutdown or encryption preparation from the shell
- VMware ESXi - SSH or ESXi Shell enabled, or lockdown mode disabled
- Web - Application Gateway WAF blocking a burst of attacks from one client
- Web - Exploit payloads in requested URLs (Log4Shell, traversal, SSRF, command injection)
- Web - WAF matched an attack but did not block it (detection mode)
- Windows - Event log cleared (Security, System or any other log)
- Windows - Group Policy object modified
- Windows - Member added to a privileged AD or local group
- Windows - NTLMv1 authentication in use
- Windows - Newly created account added to a privileged group within an hour
- Windows - One account logging on to many hosts over the network
- Windows - Possible Kerberoasting (many RC4 service tickets for one account)
- Windows - PowerShell started with an encoded command
- Windows - RDP / network logon brute force against one host
- Windows - Repeated failed logons for admin-named accounts
- Windows - Scheduled task created that runs a script host or user-writable binary
- Windows - Service account used for interactive or RDP logon
- Windows - Service installed from a user-writable path or with a shell command
- Windows - Several different accounts locked out in a short window
- Windows - Successful RDP logon from a public IP address
- Windows - Suspicious PowerShell script block (4104)
- Windows - Suspicious service install (System log 7045)
- Windows - User account created, enabled or password reset by another account

</details>

<details><summary>Google SecOps (259)</summary>

- `arcon_bulk_password_view`
- `arcon_login_failures`
- `arcon_offhours_privileged_session`
- `arcon_policy_or_role_change`
- `auth_admin_login_failures`
- `auth_bruteforce_then_success`
- `auth_builtin_admin_login`
- `auth_login_multiple_countries`
- `auth_password_changes_burst`
- `auth_password_spray_single_source`
- `auth_service_account_interactive_login`
- `auth_shared_account_many_hosts`
- `auth_spray_then_success`
- `aws_access_denied_enumeration`
- `aws_bedrock_model_access_or_logging_probe`
- `aws_cloudtrail_tampering`
- `aws_cloudwatch_logs_deleted`
- `aws_config_recorder_stopped`
- `aws_console_login_failures`
- `aws_ec2_mass_instance_launch`
- `aws_guardduty_disabled`
- `aws_iam_access_key_created`
- `aws_iam_policy_attached`
- `aws_iam_user_created`
- `aws_kms_key_deletion`
- `aws_leave_organization`
- `aws_login_profile_changed`
- `aws_mfa_deactivated`
- `aws_password_policy_weakened`
- `aws_role_trust_policy_updated`
- `aws_root_account_usage`
- `aws_s3_bucket_policy_changed`
- `aws_s3_public_access_block_removed`
- `aws_secrets_mass_retrieval`
- `aws_security_group_ingress_change`
- `aws_snapshot_or_ami_shared`
- `aws_ssm_remote_command`
- `aws_vpc_flow_logs_deleted`
- `azure_access_keys_harvesting`
- `azure_acr_credentials`
- `azure_ai_service_keys_or_deployment`
- `azure_aks_admin_credentials`
- `azure_authorization_failure_enumeration`
- `azure_automation_or_logicapp_changed`
- `azure_database_or_disk_export`
- `azure_devops_pipeline_or_secret_change`
- `azure_diagnostic_setting_deleted`
- `azure_elevate_access`
- `azure_gpu_or_mass_vm_creation`
- `azure_keyvault_deleted_or_policy_changed`
- `azure_keyvault_mass_secret_access`
- `azure_managed_identity_federated_credential`
- `azure_mass_resource_deletion`
- `azure_nsg_rule_modified`
- `azure_resource_lock_deleted`
- `azure_role_assignment_created`
- `azure_sql_destructive_or_privilege_statement`
- `azure_sql_failed_login_burst`
- `azure_sql_firewall_or_audit_weakened`
- `azure_storage_keys_listed`
- `azure_storage_public_access_changed`
- `azure_vm_run_command`
- `azure_webapp_publishing_credentials`
- `ctm_admin_login_failures`
- `ctm_admin_user_created`
- `ctm_key_destroyed_or_exported`
- `ctm_logging_disabled`
- `cyberark_builtin_admin_login`
- `cyberark_bulk_password_retrieval`
- `cyberark_master_policy_change`
- `cyberark_psm_recording_disabled`
- `cyberark_safe_permission_change`
- `cyberark_vault_login_failures`
- `dam_audit_disabled`
- `dam_bulk_data_access_single_user`
- `dam_credential_table_access`
- `dam_db_account_created`
- `dam_db_login_bruteforce`
- `dam_delete_without_where`
- `dam_destructive_ddl`
- `dam_off_hours_sensitive_access`
- `dam_os_command_execution`
- `dam_policy_violation_high`
- `dam_privilege_grant`
- `dam_service_account_interactive_tool`
- `edr_malware_not_remediated`
- `edr_multiple_alerts_single_host`
- `edr_same_threat_multiple_hosts`
- `entra_anonymous_ip_sign_in`
- `entra_app_consent_granted`
- `entra_app_only_permission_granted`
- `entra_bulk_user_deletion`
- `entra_conditional_access_changed`
- `entra_device_code_sign_in`
- `entra_directory_role_assigned`
- `entra_federated_credential_added`
- `entra_federation_settings_changed`
- `entra_guest_invited`
- `entra_high_risk_signin`
- `entra_mfa_fatigue`
- `entra_mfa_method_changed`
- `entra_sensitive_group_member_added`
- `entra_sp_credentials_added`
- `entra_sp_signin_resource_fanout`
- `entra_token_theft_risk_detection`
- `fgt_admin_login_bruteforce`
- `fgt_admin_login_from_internet`
- `fgt_av_malware_detected`
- `fgt_botnet_c2_detected`
- `fgt_config_change`
- `fgt_ips_critical_attack`
- `fgt_sslvpn_bruteforce`
- `fgt_sslvpn_exploit_attempt`
- `hsm_luna_audit_config_changed`
- `hsm_luna_key_wrap_export`
- `hsm_luna_partition_created_or_deleted`
- `hsm_luna_repeated_login_failures`
- `hsm_luna_zeroize_or_factory_reset`
- `lnx_auditd_tampering`
- `lnx_base64_decode_exec`
- `lnx_cron_persistence`
- `lnx_crypto_miner`
- `lnx_download_pipe_to_shell`
- `lnx_execution_from_tmp`
- `lnx_firewall_or_selinux_disabled`
- `lnx_history_tampering`
- `lnx_kernel_module_from_tmp`
- `lnx_ld_preload_hijack`
- `lnx_log_deletion`
- `lnx_private_key_search`
- `lnx_privileged_container`
- `lnx_reverse_shell`
- `lnx_setuid_bit_set`
- `lnx_shadow_file_access`
- `lnx_ssh_authorized_keys_modified`
- `lnx_ssh_bruteforce`
- `lnx_sudoers_or_group_escalation`
- `lnx_systemd_service_persistence`
- `lnx_webserver_spawns_shell`
- `m365_anonymous_link_created`
- `m365_audit_config_changed`
- `m365_ediscovery_search`
- `m365_inbox_or_transport_rule`
- `m365_mailbox_permission_granted`
- `m365_mass_file_download`
- `m365_sharepoint_mass_deletion`
- `m365_sharing_with_personal_domain`
- `m365_teams_external_impersonation`
- `mdc_ai_workload_threat_alert`
- `mdc_defender_plan_disabled`
- `mdc_high_severity_workload_alert`
- `mdca_activity_from_anonymous_proxy`
- `mdca_high_severity_alert`
- `mdca_mass_download`
- `mde_alert_high`
- `mde_credential_theft_alert`
- `mde_ransomware_alert`
- `mde_tamper_protection_alert`
- `mdi_domain_compromise_alert`
- `net_admin_ports_from_internet`
- `net_cleartext_protocols_to_internet`
- `net_denied_spike_single_source`
- `net_dns_nxdomain_burst_dga`
- `net_dns_to_external_resolver`
- `net_dns_tunneling_long_subdomain`
- `net_host_sweep_horizontal`
- `net_icmp_tunneling_volume`
- `net_large_outbound_transfer`
- `net_outbound_blocked_many_destinations`
- `net_port_scan_vertical`
- `net_rdp_from_internet`
- `net_smb_to_internet`
- `net_tor_ports_outbound`
- `net_traffic_to_restricted_countries`
- `o365_dlp_rule_match_burst`
- `o365_mailbox_audit_disabled`
- `o365_mailbox_forwarding_set`
- `o365_mailitemsaccessed_bulk`
- `o365_malware_attachment_delivered`
- `o365_mass_outbound_email_sender`
- `o365_phish_delivered_to_inbox`
- `o365_risky_attachment_type_inbound`
- `pam_bypass_direct_admin_login`
- `umb_c2_or_malware_blocked`
- `umb_cryptomining_domain`
- `umb_newly_seen_domains_burst`
- `umb_phishing_blocked`
- `umb_proxy_anonymizer`
- `win_accessibility_features_backdoor`
- `win_account_lockout_burst`
- `win_ad_recon_commands`
- `win_adcs_certificate_with_san`
- `win_adcs_template_or_ca_security_changed`
- `win_application_crash_burst`
- `win_archive_with_password`
- `win_asrep_roasting_no_preauth`
- `win_audit_policy_tampering`
- `win_backup_files_deleted`
- `win_backup_or_security_services_stopped`
- `win_bloodhound_collection`
- `win_browser_credential_theft`
- `win_browser_extension_side_loaded`
- `win_certutil_decode`
- `win_cmstp_odbcconf_proxy`
- `win_dcsync_tooling`
- `win_defender_tampering_powershell`
- `win_discovery_burst`
- `win_execution_from_suspicious_folder`
- `win_file_permission_weakening`
- `win_firewall_disabled`
- `win_gpo_modified`
- `win_hidden_account_created`
- `win_inhibit_system_recovery`
- `win_kerberoasting_tooling`
- `win_kerberos_delegation_modified`
- `win_lateral_network_logon_burst`
- `win_local_account_created`
- `win_local_admin_added_cmd`
- `win_lolbin_remote_payload`
- `win_lsass_credential_dump`
- `win_lsass_handle_opened`
- `win_mass_file_modification`
- `win_msbuild_installutil_proxy`
- `win_new_account_then_privileged_group`
- `win_new_credentials_logon`
- `win_ntds_dit_extraction`
- `win_ntlmv1_logon`
- `win_obfuscated_command_line`
- `win_offensive_tooling`
- `win_office_spawns_shell`
- `win_powershell_amsi_bypass`
- `win_powershell_download_cradle`
- `win_powershell_encoded_command`
- `win_powershell_suspicious_flags`
- `win_print_volume_spike`
- `win_privileged_group_member_added`
- `win_psexec_remote_execution`
- `win_ransom_note_files`
- `win_rclone_exfiltration`
- `win_rdp_bruteforce`
- `win_rdp_enabled_via_registry`
- `win_registry_run_key_persistence`
- `win_remote_access_tool`
- `win_safe_mode_boot_set`
- `win_sam_hive_dump`
- `win_schtasks_suspicious_create`
- `win_secure_delete_wipe`
- `win_security_log_cleared`
- `win_security_tool_killed`
- `win_service_created_suspicious_path`
- `win_sqlserver_spawns_shell`
- `win_tunneling_tool`
- `win_uac_bypass_or_service_elevation`
- `win_usn_journal_deletion`
- `win_vulnerable_driver_loaded`
- `win_webserver_spawns_shell`
- `win_webshell_file_written`
- `win_wmi_spawns_shell`
- `win_wmic_remote_process_create`

</details>
