# Dataset provenance and preparation report

Generated UTC: `2026-11-28T09:33:14Z`

## Scope and safety

Only allowlisted JSON/JSONL/CSV/XML/EVTX/log telemetry, ATT&CK reference data, two OpTC annotation archives, two small WinLOLBIN-GT sample CSVs, and the small WASP telemetry ZIP were fetched. Repository scripts, executables, malware binaries, attack tools, and external payloads were excluded. ZIP members were validated and read as inert data; log and command-line fields were never executed.
Scenario names and MITRE technique labels are context only. Published process/sample labels are used only when a direct row label matches the model input granularity and has documented provenance. Process or scenario labels are never broadcast to individual events. PowerShell or LOLBIN use alone is not a maliciousness label.
Sensitive values are redacted in processed records. Raw public files remain under `datasets/raw/`; access and redistribution must follow each listed source license.

## Sources and licenses

| Source | License reported by repository | Commit | Files downloaded | Bytes | Notes |
|---|---|---|---:|---:|---|
| [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | GPL-3.0 | `4ceed2f4706d` | 278 | 52,910,698 | Windows event-log samples mapped by repository maintainers to attack scenarios; no per-event verdict is inferred. |
| [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data) | MITRE ATT&CK license in LICENSE.txt; reproduce MITRE's copyright designation. | `a8db2f52eb93` | 1 | 55,277,605 | Enterprise ATT&CK STIX reference for validating technique identifiers; not telemetry or a training label source. |
| [AT03380/optc-labels](https://github.com/AT03380/optc-labels) | Repository README states reproduced OpTC data and labels are public domain; code is AGPL-3.0; supplementary materials CC BY-SA 4.0. | `64c9f9b2e1a1` | 2 | 65,258,459 | Two allowlisted OpTC research label archives (malicious event set and analyst-task mapping). Labels include event/process scope; only directly grounded event-level red-team records may supervise. No complement-as-benign labeling. |
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | MIT | `d9d40ef123d2` | 1 | 39,654,430 | Public Windows telemetry; one documented JSON event stream selected. Scenario context is not an event label. |
| [splunk/attack_data](https://github.com/splunk/attack_data) | Apache-2.0 | `dee658ae32f1` | 4 | 79,075,454 | Selected PowerShell, Sysmon, and WMI event logs only; allowlisted Git LFS telemetry data is fetched by exact path. |
| [10.17632/gj8vp49xm5.1](https://data.mendeley.com/datasets/gj8vp49xm5/1) | CC BY 4.0 (Mendeley Data record DOI 10.17632/gj8vp49xm5.1). | `gj8vp49xm5.1` | 1 | 1,033,462 | WASP process snapshots: controlled injection and paired clean data plus longitudinal benign Windows process telemetry. One small (1 MB) ZIP is fetched; it contains five CSV telemetry files and no executable payloads. |
| [10.5281/zenodo.20533434](https://zenodo.org/records/20533434) | CC BY 4.0 (Zenodo record license; cite record DOI 10.5281/zenodo.20533434). | `zenodo.20533` | 2 | 828,387 | WinLOLBIN-GT sampled Sysmon Event ID 1 process-creation records with explicit controlled-lab benign/malicious labels. Only the two 500-row unprocessed sample CSVs are fetched; the multi-GB corpus is excluded. |

### Git LFS inspection

Splunk's `.gitattributes` marks dataset logs for LFS. The downloader resolved only these four allowlisted telemetry pointers, checked each declared SHA-256 and actual byte count, and did not fetch other LFS objects:

| LFS path | Actual bytes | SHA-256 |
|---|---:|---|
| `datasets/attack_techniques/T1047/atomic_red_team/windows-powershell.log` | 22,435,821 | `7bdc2170065256ac521e618a6a134e62371bc60b5cde151727d32a7632a58960` |
| `datasets/attack_techniques/T1059.001/atomic_red_team/windows-powershell.log` | 6,258,507 | `e9e52568079c3ad360278023912990b9ea2143aa85eacc24f01ba46163a2ccd7` |
| `datasets/attack_techniques/T1059.001/atomic_red_team/windows-sysmon.log` | 38,928,903 | `8f71b2a0ef81892551cd6a9ad115b8ec5c42d9f2071547b064c496511898c4e9` |
| `datasets/attack_techniques/T1059.001/powershell_execution_policy/windows-powershell.log` | 11,452,223 | `8dae5fcdfb04fd93a27ac606023310f054d208e6db61326b9a86286354e8bc41` |

Repository-level license metadata does not automatically resolve third-party data licensing. Review attribution and downstream model-distribution terms, especially for GPL-3.0 EVTX samples and MITRE ATT&CK content.

## Ingestion results

- Unique normalized records: **1,200,690**
- Exact duplicate records skipped: **11,187**
- Identical repository files skipped before a second download: **1** (69,632 bytes)
- Parse errors: **0**
- Unlabeled candidates: **1,193,508**
- Quality-gated SFT samples: **7,182**
- Labels inferred from scenario names, file paths, PowerShell use, or rule matches: **0**
- MITRE STIX IDs available for validation: **867**
- Inferred MITRE IDs rejected as absent from STIX: **0**
- Accepted samples by source/class: `{"wasp_process_snapshots": {"BENIGN": 4286, "MALICIOUS": 1896}, "winlolbin_gt": {"BENIGN": 500, "MALICIOUS": 500}}`
- Accepted samples by source/granularity: `{"wasp_process_snapshots": {"process_group": 1182, "sample": 5000}, "winlolbin_gt": {"process": 1000}}`
- Source numeric confidence: **0**; null confidence preserved: **7,182**; method assessments: `{"high": 7182}`

### Source files

| Dataset file | Format | Bytes | Status | Parsed rows |
|---|---|---:|---|---:|
| `evtx_attack_samples/AutomatedTestingTools/Malware/DE_timestomp_and_dll_sideloading_and_RunPersist.evtx` | evtx | 69,632 | parsed | 23 |
| `evtx_attack_samples/AutomatedTestingTools/Malware/rundll32_cmd_schtask.evtx` | evtx | 69,632 | parsed | 50 |
| `evtx_attack_samples/AutomatedTestingTools/Malware/rundll32_hollowing_wermgr_masquerading.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/AutomatedTestingTools/Malware/sideloading_injection_persistence_run_key.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/AutomatedTestingTools/Malware/sideloading_uacbypass_rundll32_injection_c2.evtx` | evtx | 69,632 | parsed | 18 |
| `evtx_attack_samples/AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx` | evtx | 1,118,208 | parsed | 565 |
| `evtx_attack_samples/AutomatedTestingTools/WinDefender_Events_1117_1116_AtomicRedTeam.evtx` | evtx | 69,632 | parsed | 11 |
| `evtx_attack_samples/AutomatedTestingTools/panache_sysmon_vs_EDRTestingScript.evtx` | evtx | 1,118,208 | parsed | 122 |
| `evtx_attack_samples/Command and Control/DE_RDP_Tunnel_5156.evtx` | evtx | 69,632 | parsed | 101 |
| `evtx_attack_samples/Command and Control/DE_RDP_Tunneling_4624.evtx` | evtx | 69,632 | parsed | 18 |
| `evtx_attack_samples/Command and Control/DE_RDP_Tunneling_TerminalServices-RemoteConnectionManagerOperational_1149.evtx` | evtx | 1,118,208 | parsed | 228 |
| `evtx_attack_samples/Command and Control/DE_sysmon-3-rdp-tun.evtx` | evtx | 69,632 | parsed | 73 |
| `evtx_attack_samples/Command and Control/bits_openvpn.evtx` | evtx | 1,118,208 | parsed | 1,537 |
| `evtx_attack_samples/Command and Control/tunna_iis_rdp_smb_tunneling_sysmon_3.evtx` | evtx | 69,632 | parsed | 12 |
| `evtx_attack_samples/Credential Access/4794_DSRM_password_change_t1098.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Credential Access/ACL_ForcePwd_SPNAdd_User_Computer_Accounts.evtx` | evtx | 1,118,208 | parsed | 55 |
| `evtx_attack_samples/Credential Access/CA_4624_4625_LogonType2_LogonProc_chrome.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Credential Access/CA_DCSync_4662.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Credential Access/CA_Mimikatz_Memssp_Default_Logs_Sysmon_11.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Credential Access/CA_PetiPotam_etw_rpc_efsr_5_6.evtx` | evtx | 10,555,392 | parsed | 29,109 |
| `evtx_attack_samples/Credential Access/CA_chrome_firefox_opera_4663.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Credential Access/CA_hashdump_4663_4656_lsass_access.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Credential Access/CA_keefarce_keepass_credump.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Credential Access/CA_keepass_KeeThief_Get-KeePassDatabaseKey.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Credential Access/CA_protectedstorage_5145_rpc_masterkey.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Credential Access/CA_sysmon_hashdump_cmd_meterpreter.evtx` | evtx | 69,632 | parsed | 9 |
| `evtx_attack_samples/Credential Access/CA_teamviewer-dumper_sysmon_10.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Credential Access/LsassSilentProcessExit_process_exit_monitor_3001_lsass.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Credential Access/MSSQL_multiple_failed_logon_EventID_18456.evtx` | evtx | 69,632 | parsed | 10 |
| `evtx_attack_samples/Credential Access/Powershell_4104_MiniDumpWriteDump_Lsass.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Credential Access/Sysmon13_MachineAccount_Password_Hash_Changed_via_LsarSetSecret.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Credential Access/Sysmon_13_Local_Admin_Password_Changed.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Credential Access/Zerologon_CVE-2020-1472_DFIR_System_NetLogon_Error_EventID_5805.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Credential Access/Zerologon_VoidSec_CVE-2020-1472_4626_LT3_Anonym_follwedby_4742_DC_Anony_DC.evtx` | evtx | 69,632 | parsed | 9 |
| `evtx_attack_samples/Credential Access/babyshark_mimikatz_powershell.evtx` | evtx | 69,632 | parsed | 33 |
| `evtx_attack_samples/Credential Access/dc_applog_ntdsutil_dfir_325_326_327.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Credential Access/discovery_sysmon_1_iis_pwd_and_config_discovery_appcmd.evtx` | evtx | 1,118,208 | parsed | 40 |
| `evtx_attack_samples/Credential Access/etw_rpc_zerologon.evtx` | evtx | 1,118,208 | parsed | 415 |
| `evtx_attack_samples/Credential Access/kerberos_pwd_spray_4771.evtx` | evtx | 69,632 | parsed | 12 |
| `evtx_attack_samples/Credential Access/phish_windows_credentials_powershell_scriptblockLog_4104.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Credential Access/ppl_bypass_ppldump_knowdll_hijack_sysmon_security.evtx` | evtx | 69,632 | parsed | 20 |
| `evtx_attack_samples/Credential Access/remote_pwd_reset_rpc_mimikatz_postzerologon_target_DC.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Credential Access/remote_sam_registry_access_via_backup_operator_priv.evtx` | evtx | 69,632 | parsed | 31 |
| `evtx_attack_samples/Credential Access/sysmon17_18_kekeo_tsssp_default_np.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Credential Access/sysmon_10_11_lsass_memdump.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Credential Access/sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx` | evtx | 69,632 | parsed | 15 |
| `evtx_attack_samples/Credential Access/sysmon_10_1_memdump_comsvcs_minidump.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Credential Access/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Credential Access/sysmon_13_keylogger_directx.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Credential Access/sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Credential Access/sysmon_3_10_Invoke-Mimikatz_hosted_Github.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Credential Access/sysmon_rdrleakdiag_lsass_dump.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Credential Access/tutto_malseclogon.evtx` | evtx | 69,632 | parsed | 15 |
| `evtx_attack_samples/Defense Evasion/DE_104_system_log_cleared.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Defense Evasion/DE_1102_security_log_cleared.evtx` | evtx | 1,118,208 | parsed | 112 |
| `evtx_attack_samples/Defense Evasion/DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Defense Evasion/DE_EventLog_Service_Crashed.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Defense Evasion/DE_Fake_ComputerAccount_4720.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Defense Evasion/DE_KernelDebug_and_TestSigning_ON_Security_4826.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Defense Evasion/DE_Powershell_CLM_Disabled_Sysmon_12.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Defense Evasion/DE_ProcessHerpaderping_Sysmon_11_10_1_7.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Defense Evasion/DE_UAC_Disabled_Sysmon_12_13.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Defense Evasion/DE_WinEventLogSvc_Crash_System_7036.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Defense Evasion/DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx` | evtx | 69,632 | parsed | 11 |
| `evtx_attack_samples/Defense Evasion/DE_renamed_psexec_service_sysmon_17_18.evtx` | evtx | 69,632 | parsed | 11 |
| `evtx_attack_samples/Defense Evasion/DE_suspicious_remote_eventlog_svc_access_5145.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Defense Evasion/DE_xp_cmdshell_enabled_MSSQL_EID_15457.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Defense Evasion/DSE_bypass_BYOV_TDL_dummydriver_sysmon_6_7_13.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Defense Evasion/Sysmon 7  Update Session Orchestrator Dll Hijack.evtx` | evtx | 1,118,208 | parsed | 64 |
| `evtx_attack_samples/Defense Evasion/Sysmon 7 dllhijack_cdpsshims_CDPSvc.evtx` | evtx | 69,632 | parsed | 13 |
| `evtx_attack_samples/Defense Evasion/Sysmon_10_Evasion_Suspicious_NtOpenProcess_CallTrace.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Defense Evasion/Sysmon_12_DE_AntiForensics_MRU_DeleteKey.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Defense Evasion/Win_4985_T1186_Process_Doppelganging.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Defense Evasion/apt10_jjs_sideloading_prochollowing_persist_as_service_sysmon_1_7_8_13.evtx` | evtx | 69,632 | parsed | 11 |
| `evtx_attack_samples/Defense Evasion/de_PsScriptBlockLogging_disabled_sysmon12_13.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Defense Evasion/de_hiding_files_via_attrib_cmdlet.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Defense Evasion/de_portforward_netsh_rdp_sysmon_13_1.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Defense Evasion/de_powershell_execpolicy_changed_sysmon_13.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Defense Evasion/de_sysmon_13_VBA_Security_AccessVBOM.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Defense Evasion/de_unmanagedpowershell_psinject_sysmon_7_8_10.evtx` | evtx | 69,632 | parsed | 84 |
| `evtx_attack_samples/Defense Evasion/evasion_codeinj_odzhan_conhost_sysmon_10_1.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Defense Evasion/evasion_codeinj_odzhan_spoolsv_sysmon_10_1.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Defense Evasion/faxhell_sysmon_7_1_18_3_bindshell_dllhijack.evtx` | evtx | 69,632 | parsed | 10 |
| `evtx_attack_samples/Defense Evasion/meterpreter_migrate_to_explorer_sysmon_8.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Defense Evasion/process_suspend_sysmon_10_ga_800.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Defense Evasion/sideloading_wwlib_sysmon_7_1_11.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Defense Evasion/sysmon_10_1_ppid_spoofing.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Defense Evasion/sysmon_13_rdp_settings_tampering.evtx` | evtx | 69,632 | parsed | 20 |
| `evtx_attack_samples/Defense Evasion/sysmon_2_11_evasion_timestomp_MACE.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Discovery/4799_remote_local_groups_enumeration.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Discovery/Discovery_Remote_System_NamedPipes_Sysmon_18.evtx` | evtx | 69,632 | parsed | 20 |
| `evtx_attack_samples/Discovery/dicovery_4661_net_group_domain_admins_target.evtx` | evtx | 1,118,208 | parsed | 63 |
| `evtx_attack_samples/Discovery/discovery_UEFI_Settings_rweverything_sysmon_6.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Discovery/discovery_bloodhound.evtx` | evtx | 69,632 | parsed | 10 |
| `evtx_attack_samples/Discovery/discovery_enum_shares_target_sysmon_3_18.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Discovery/discovery_local_user_or_group_windows_security_4799_4798.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Discovery/discovery_meterpreter_ps_cmd_process_listing_sysmon_10.evtx` | evtx | 1,118,208 | parsed | 52 |
| `evtx_attack_samples/Discovery/discovery_psloggedon.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Discovery/discovery_sysmon_18_Invoke_UserHunter_NetSessionEnum_DC-srvsvc.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Discovery/discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx` | evtx | 69,632 | parsed | 9 |
| `evtx_attack_samples/Execution/Exec_sysmon_meterpreter_reversetcp_msipackage.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Execution/Exec_via_cpl_Application_Experience_EventID_17_ControlPanelApplet.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Execution/Sysmon_Exec_CompiledHTML.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Execution/Sysmon_meterpreter_ReflectivePEInjection_to_notepad_.evtx` | evtx | 69,632 | parsed | 13 |
| `evtx_attack_samples/Execution/evasion_execution_imageload_wuauclt_lolbas.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Execution/exec_driveby_cve-2018-15982_sysmon_1_10.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Execution/exec_msxsl_xsl_sysmon_1_7.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Execution/exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Execution/exec_sysmon_1_11_lolbin_rundll32_openurl_FileProtocolHandler.evtx` | evtx | 69,632 | parsed | 11 |
| `evtx_attack_samples/Execution/exec_sysmon_1_11_lolbin_rundll32_shdocvw_openurl.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Execution/exec_sysmon_1_11_lolbin_rundll32_zipfldr_RouteTheCall.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Execution/exec_sysmon_1_7_jscript9_defense_evasion.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Execution/exec_sysmon_1_ftp.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Execution/exec_sysmon_1_lolbin_pcalua.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Execution/exec_sysmon_1_lolbin_renamed_regsvr32_scrobj.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Execution/exec_sysmon_1_lolbin_rundll32_advpack_RegisterOCX.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Execution/exec_sysmon_1_rundll32_pcwutl_LaunchApplication.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Execution/exec_sysmon_lobin_regsvr32_sct.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Execution/exec_wmic_xsl_internet_sysmon_3_1_11.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Execution/execution_evasion_visual_studio_prebuild_event.evtx` | evtx | 69,632 | parsed | 29 |
| `evtx_attack_samples/Execution/revshell_cmd_svchost_sysmon_1.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Execution/rogue_msi_url_1040_1042.evtx` | evtx | 1,118,208 | parsed | 351 |
| `evtx_attack_samples/Execution/susp_explorer_exec.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Execution/susp_explorer_exec_root_cmdline_@rimpq_@CyberRaiju.evtx` | evtx | 69,632 | parsed | 10 |
| `evtx_attack_samples/Execution/sysmon_11_1_lolbas_downldr_desktopimgdownldr.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Execution/sysmon_1_11_rundll32_cpl_ostap.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Execution/sysmon_exec_from_vss_persistence.evtx` | evtx | 69,632 | parsed | 17 |
| `evtx_attack_samples/Execution/sysmon_lolbas_rundll32_zipfldr_routethecall_shell.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Execution/sysmon_lolbin_bohops_vshadow_exec.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Execution/sysmon_mshta_sharpshooter_stageless_meterpreter.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Execution/sysmon_vbs_sharpshooter_stageless_meterpreter.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Execution/sysmon_zipexec.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Execution/temp_scheduled_task_4698_4699.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Execution/windows_bits_4_59_60_lolbas desktopimgdownldr.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Lateral Movement/DFIR_RDP_Client_TimeZone_RdpCoreTs_104_example.evtx` | evtx | 69,632 | parsed | 21 |
| `evtx_attack_samples/Lateral Movement/ImpersonateUser-via local Pass The Hash Sysmon and Security.evtx` | evtx | 69,632 | parsed | 14 |
| `evtx_attack_samples/Lateral Movement/LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Lateral Movement/LM_5145_Remote_FileCopy.evtx` | evtx | 1,118,208 | parsed | 869 |
| `evtx_attack_samples/Lateral Movement/LM_DCOM_MSHTA_LethalHTA_Sysmon_3_1.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Lateral Movement/LM_ImageLoad_NFSH_Sysmon_7.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Lateral Movement/LM_NewShare_Added_Sysmon_12_13.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Lateral Movement/LM_PowershellRemoting_sysmon_1_wsmprovhost.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Lateral Movement/LM_REMCOM_5145_TargetHost.evtx` | evtx | 69,632 | parsed | 30 |
| `evtx_attack_samples/Lateral Movement/LM_Remote_Service01_5145_svcctl.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Lateral Movement/LM_Remote_Service02_7045.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Lateral Movement/LM_ScheduledTask_ATSVC_target_host.evtx` | evtx | 69,632 | parsed | 32 |
| `evtx_attack_samples/Lateral Movement/LM_WMIC_4648_rpcss.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Lateral Movement/LM_WMI_4624_4688_TargetHost.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Lateral Movement/LM_add_new_namedpipe_tp_nullsession_registry_turla_like_ttp.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Lateral Movement/LM_dcom_shwnd_shbrwnd_mmc20_failed_traces_system_10016.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Lateral Movement/LM_impacket_docmexec_mmc_sysmon_01.evtx` | evtx | 69,632 | parsed | 9 |
| `evtx_attack_samples/Lateral Movement/LM_regsvc_DirectoryServiceExtPt_Lsass_NTDS_AdamXpn.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Lateral Movement/LM_renamed_psexecsvc_5145.evtx` | evtx | 69,632 | parsed | 22 |
| `evtx_attack_samples/Lateral Movement/LM_sysmon_1_12_13_3_tsclient_SharpRdp.evtx` | evtx | 69,632 | parsed | 9 |
| `evtx_attack_samples/Lateral Movement/LM_sysmon_3_12_13_1_SharpRDP.evtx` | evtx | 69,632 | parsed | 38 |
| `evtx_attack_samples/Lateral Movement/LM_sysmon_3_DCOM_ShellBrowserWindow_ShellWindows.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Lateral Movement/LM_sysmon_psexec_smb_meterpreter.evtx` | evtx | 69,632 | parsed | 10 |
| `evtx_attack_samples/Lateral Movement/LM_sysmon_remote_task_src_powershell.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Lateral Movement/LM_tsclient_startup_folder.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Lateral Movement/LM_typical_IIS_webshell_sysmon_1_10_traces.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Lateral Movement/LM_winrm_exec_sysmon_1_winrshost.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Lateral Movement/LM_winrm_target_wrmlogs_91_wsmanShellStarted_poorLog.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Lateral Movement/LM_wmi_PoisonHandler_Mr-Un1k0d3r_sysmon_1_13.evtx` | evtx | 69,632 | parsed | 15 |
| `evtx_attack_samples/Lateral Movement/LM_wmiexec_impacket_sysmon_whoami.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Lateral Movement/LM_xp_cmdshell_MSSQL_Events.evtx` | evtx | 69,632 | parsed | 17 |
| `evtx_attack_samples/Lateral Movement/MSSQL_15281_xp_cmdshell_exec_failed_attempt.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Lateral Movement/RemotePowerShell_MS_Windows-Remote_Management_EventID_169.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Lateral Movement/dfir_rdpsharp_target_RdpCoreTs_168_68_131.evtx` | evtx | 69,632 | parsed | 40 |
| `evtx_attack_samples/Lateral Movement/lateral_movement_startup_3_11.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Lateral Movement/lm_remote_registry_sysmon_1_13_3.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Lateral Movement/lm_sysmon_18_remshell_over_namedpipe.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Lateral Movement/net_share_drive_5142.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Lateral Movement/powercat_revShell_sysmon_1_3.evtx` | evtx | 69,632 | parsed | 9 |
| `evtx_attack_samples/Lateral Movement/remote task update 4624 4702 same logonid.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Lateral Movement/remote_file_copy_system_proc_file_write_sysmon_11.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Lateral Movement/sharprdp_sysmon_7_mstscax.dll.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Lateral Movement/smb_bi_auth_conn_spoolsample.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Lateral Movement/smbmap_upload_exec_sysmon.evtx` | evtx | 69,632 | parsed | 27 |
| `evtx_attack_samples/Lateral Movement/spoolsample_5145.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Lateral Movement/sysmon_1_exec_via_sql_xpcmdshell.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Lateral Movement/wmi_remote_registry_sysmon.evtx` | evtx | 69,632 | parsed | 13 |
| `evtx_attack_samples/Other/emotet/exec_emotet_ps_4104.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Other/emotet/exec_emotet_ps_800_get-item.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Other/emotet/exec_emotet_ps_800_invoke-item.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Other/emotet/exec_emotet_ps_800_new-item.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Other/emotet/exec_emotet_ps_800_new-object.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Other/emotet/exec_emotet_sysmon_1.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Other/maldoc_mshta_via_shellbrowserwind_rundll32.evtx` | evtx | 69,632 | parsed | 11 |
| `evtx_attack_samples/Other/rdpcorets_148_mst120_bluekeep_rpdscan_full.evtx` | evtx | 1,118,208 | parsed | 733 |
| `evtx_attack_samples/Persistence/DACL_DCSync_Right_Powerview_ Add-DomainObjectAcl.evtx` | evtx | 1,118,208 | parsed | 28 |
| `evtx_attack_samples/Persistence/Network_Service_Guest_added_to_admins_4732.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Persistence/Persistence_Shime_Microsoft-Windows-Application-Experience_Program-Telemetry_500.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Persistence/Persistence_Winsock_Catalog Change EventId_1.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Persistence/evasion_persis_hidden_run_keyvalue_sysmon_13.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Persistence/persist_bitsadmin_Microsoft-Windows-Bits-Client-Operational.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Persistence/persist_firefox_comhijack_sysmon_11_13_7_1.evtx` | evtx | 69,632 | parsed | 19 |
| `evtx_attack_samples/Persistence/persist_turla_outlook_backdoor_comhijack.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Persistence/persist_valid_account_guest_rid_hijack.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Persistence/persistence_SilentProcessExit_ImageHijack_sysmon_13_1.evtx` | evtx | 69,632 | parsed | 13 |
| `evtx_attack_samples/Persistence/persistence_accessibility_features_osk_sysmon1.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Persistence/persistence_hidden_local_account_sysmon.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Persistence/persistence_pendingGPO_sysmon_13.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Persistence/persistence_security_dcshadow_4742.evtx` | evtx | 69,632 | parsed | 10 |
| `evtx_attack_samples/Persistence/persistence_startup_UserShellStartup_Folder_Changed_sysmon_13.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Persistence/persistence_sysmon_11_13_1_shime_appfix.evtx` | evtx | 1,118,208 | parsed | 237 |
| `evtx_attack_samples/Persistence/sysmon_13_1_persistence_via_winlogon_shell.evtx` | evtx | 69,632 | parsed | 25 |
| `evtx_attack_samples/Persistence/sysmon_1_persist_bitsjob_SetNotifyCmdLine.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Persistence/sysmon_1_smss_child_proc_bootexecute_setupexecute.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Persistence/sysmon_20_21_1_CommandLineEventConsumer.evtx` | evtx | 69,632 | parsed | 17 |
| `evtx_attack_samples/Persistence/sysmon_local_account_creation_and_added_admingroup_12_13.evtx` | evtx | 69,632 | parsed | 17 |
| `evtx_attack_samples/Persistence/wmighost_sysmon_20_21_1.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Privilege Escalation/4624 LT3 AnonymousLogon Localhost - JuicyPotato.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Privilege Escalation/4765_sidhistory_add_t1178.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Privilege Escalation/CVE-2020-0796_SMBV3Ghost_LocalPrivEsc_Sysmon_3_1_10.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Privilege Escalation/EfsPotato_sysmon_17_18_privesc_seimpersonate_to_system.evtx` | evtx | 69,632 | parsed | 20 |
| `evtx_attack_samples/Privilege Escalation/Invoke_TokenDuplication_UAC_Bypass4624.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Privilege Escalation/NTLM2SelfRelay-med0x2e-security_4624_4688.evtx` | evtx | 69,632 | parsed | 11 |
| `evtx_attack_samples/Privilege Escalation/PrivEsc_CVE-2020-1313_Sysmon_13_UScheduler_Cmdline.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Privilege Escalation/PrivEsc_Imperson_NetSvc_to_Sys_Decoder_Sysmon_1_17_18.evtx` | evtx | 69,632 | parsed | 13 |
| `evtx_attack_samples/Privilege Escalation/PrivEsc_NetSvc_SessionToken_Retrival_via_localSMB_Auth_5145.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Privilege Escalation/PrivEsc_SeImpersonatePriv_enabled_back_for_upnp_localsvc_4698.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Privilege Escalation/RogueWinRM.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Privilege Escalation/Runas_4624_4648_Webshell_CreateProcessAsUserA.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_13_1_UACBypass_SDCLTBypass.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_13_1_UAC_Bypass_EventVwrBypass.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_22.evtx` | evtx | 69,632 | parsed | 19 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_23.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_30.evtx` | evtx | 69,632 | parsed | 11 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_32.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_33.evtx` | evtx | 69,632 | parsed | 9 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_34.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_36_FileCreate.evtx` | evtx | 69,632 | parsed | 13 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_37_FileCreate.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_38.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_39.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_41.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_43.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_45.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_53.evtx` | evtx | 69,632 | parsed | 14 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_54.evtx` | evtx | 69,632 | parsed | 10 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_56.evtx` | evtx | 69,632 | parsed | 15 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_63.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_UACME_64.evtx` | evtx | 1,118,208 | parsed | 530 |
| `evtx_attack_samples/Privilege Escalation/Sysmon_uacme_58.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Privilege Escalation/System_7045_namedpipe_privesc.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Privilege Escalation/UACME_59_Sysmon.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Privilege Escalation/UACME_61_Changepk.evtx` | evtx | 69,632 | parsed | 2 |
| `evtx_attack_samples/Privilege Escalation/eop_appcontainer_il_broker_filewrite.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Privilege Escalation/privesc_KrbRelayUp_windows_4624.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/Privilege Escalation/privesc_registry_symlink_CVE-2020-1377.evtx` | evtx | 69,632 | parsed | 30 |
| `evtx_attack_samples/Privilege Escalation/privesc_roguepotato_sysmon_17_18.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Privilege Escalation/privesc_rotten_potato_from_webshell_metasploit_sysmon_1_8_3.evtx` | evtx | 69,632 | parsed | 13 |
| `evtx_attack_samples/Privilege Escalation/privesc_seimpersonate_tosys_spoolsv_sysmon_17_18.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Privilege Escalation/privesc_spoolfool_mahdihtm_sysmon_1_11_7_13.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Privilege Escalation/privesc_spoolsv_spl_file_write_sysmon11.evtx` | evtx | 69,632 | parsed | 37 |
| `evtx_attack_samples/Privilege Escalation/privesc_sysmon_cve_20201030_spooler.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Privilege Escalation/privesc_unquoted_svc_sysmon_1_11.evtx` | evtx | 1,118,208 | parsed | 87 |
| `evtx_attack_samples/Privilege Escalation/privexchange_dirkjan.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Privilege Escalation/samaccount_spoofing_CVE-2021-42287_CVE-2021-42278_DC_securitylogs.evtx` | evtx | 69,632 | parsed | 18 |
| `evtx_attack_samples/Privilege Escalation/security_4624_4673_token_manip.evtx` | evtx | 69,632 | parsed | 14 |
| `evtx_attack_samples/Privilege Escalation/sysmon_11_1_15_WScriptBypassUAC.evtx` | evtx | 69,632 | parsed | 15 |
| `evtx_attack_samples/Privilege Escalation/sysmon_11_1_7_uacbypass_cliconfg.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Privilege Escalation/sysmon_11_7_1_uacbypass_windirectory_mocking.evtx` | evtx | 69,632 | parsed | 10 |
| `evtx_attack_samples/Privilege Escalation/sysmon_13_1_12_11_perfmonUACBypass.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Privilege Escalation/sysmon_13_1_compmgmtlauncherUACBypass.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Privilege Escalation/sysmon_13_1_meterpreter_getsystem_NamedPipeImpersonation.evtx` | evtx | 69,632 | parsed | 4 |
| `evtx_attack_samples/Privilege Escalation/sysmon_1_11_exec_as_system_via_schedtask.evtx` | evtx | 69,632 | parsed | 6 |
| `evtx_attack_samples/Privilege Escalation/sysmon_1_13_11_cmstp_ini_uacbypass.evtx` | evtx | 69,632 | parsed | 5 |
| `evtx_attack_samples/Privilege Escalation/sysmon_1_13_UACBypass_AppPath_Control.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Privilege Escalation/sysmon_1_7_11_mcx2prov_uacbypass.evtx` | evtx | 69,632 | parsed | 9 |
| `evtx_attack_samples/Privilege Escalation/sysmon_1_7_11_migwiz.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Privilege Escalation/sysmon_1_7_11_sysprep_uacbypass.evtx` | evtx | 69,632 | parsed | 7 |
| `evtx_attack_samples/Privilege Escalation/sysmon_1_7_elevate_uacbypass_sysprep.evtx` | evtx | 69,632 | parsed | 15 |
| `evtx_attack_samples/Privilege Escalation/sysmon_privesc_from_admin_to_system_handle_inheritance.evtx` | evtx | 69,632 | parsed | 3 |
| `evtx_attack_samples/Privilege Escalation/sysmon_privesc_psexec_dwell.evtx` | evtx | 69,632 | parsed | 12 |
| `evtx_attack_samples/Privilege Escalation/sysmon_uacbypass_CDSSync_schtask_hijack_byeintegrity5.evtx` | evtx | 69,632 | parsed | 8 |
| `evtx_attack_samples/Privilege Escalation/win10_4703_SeDebugPrivilege_enabled.evtx` | evtx | 69,632 | parsed | 1 |
| `evtx_attack_samples/evtx_data.csv` | csv | 4,262,506 | parsed_reference_only | 4,633 |
| `otrf_security_datasets/datasets/atomic/windows/lateral_movement/host/purplesharp_ad_playbook_I_2020-10-22042947.json` | json | 39,654,430 | parsed | 25,993 |
| `splunk_attack_data/datasets/attack_techniques/T1047/atomic_red_team/windows-powershell.log` | log | 22,435,821 | parsed | 642,820 |
| `splunk_attack_data/datasets/attack_techniques/T1059.001/atomic_red_team/windows-powershell.log` | log | 6,258,507 | parsed | 167,420 |
| `splunk_attack_data/datasets/attack_techniques/T1059.001/atomic_red_team/windows-sysmon.log` | log | 38,928,903 | parsed | 21,926 |
| `splunk_attack_data/datasets/attack_techniques/T1059.001/powershell_execution_policy/windows-powershell.log` | log | 11,452,223 | parsed | 297,998 |
| `winlolbin_gt/winlolbin_gt_sample_unprocessed_benign_500_lines.csv` | csv | 410,377 | parsed_and_labeled | 500 |
| `winlolbin_gt/winlolbin_gt_sample_unprocessed_malicious_500_lines.csv` | csv | 418,010 | parsed_and_labeled | 500 |
| `wasp_process_snapshots/WASP_dataset.zip` | zip of allowlisted CSV telemetry | 1,033,462 | audited_and_sampled | 6,182 |
| `mitre_attack_stix/enterprise-attack/enterprise-attack.json` | json | 55,277,605 | reference_only | 0 |
| `optc_event_labels/labels/malicious.zip` | zip label data | 52,964,839 | label_audit_only | 0 |
| `optc_event_labels/tasks/tasks.zip` | zip label data | 12,293,620 | label_audit_only | 0 |

## Supervised split status

| Split | Samples | Class counts |
|---|---:|---|
| train | 5,744 | `{"BENIGN": 3828, "MALICIOUS": 1916}` |
| validation | 719 | `{"BENIGN": 479, "MALICIOUS": 240}` |
| test | 719 | `{"BENIGN": 479, "MALICIOUS": 240}` |

Split strategy: deterministic **80/10/10 connected-component allocation** by documented scenario/pair/run group and process/binary identity; related rows stay together. The actual ratio can differ when a group is larger than a target split. Cross-split group overlap: **0**; process/binary overlap: **0**; exact telemetry fingerprint overlap: **0**; record-ID overlap: **0**.

SFT samples are emitted only when the source annotation is validated and matches the input granularity. Unlabeled events remain UNKNOWN and excluded. Optional `datasets/verified_labels.jsonl` sidecars must target a real `record_id` and preserve source, original label, granularity, method, and confidence basis. Published confidence remains null when absent; human-reviewed MALICIOUS/BENIGN requires numeric confidence >=0.80 and observed evidence. Scenario labels are never copied to individual events.

## Limitations and coverage gaps

The raw telemetry pool is predominantly attack-associated. WinLOLBIN-GT supplies 500 documented benign dual-use/administrative process samples; legitimate-admin performance is measured only on test rows carrying that source tag. WASP's process-memory and ETW/kernel-audit features require an extended Windows sensor and are not all available from stock Sysmon. The deployment agent must collect them or mark them missing before relying on those patterns.

The 5,000-sample target is counted only from distinct, evidence-backed source labels. No rows are repeated or assigned AI-generated labels to reach it. Current raw event-candidate counts are not training-label counts.

## Reproducibility

Re-run with `python PREPARE_DATASETS.py`. Download URLs, commit SHAs, file hashes, LFS details, and license copies are recorded in `datasets/raw/download_manifest.json`.
