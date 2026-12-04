# Discovery (TA0007) depth-4 detection content.
# Sources: public SigmaHQ process_creation rules, Atomic Red Team tests,
# MITRE ATT&CK procedure examples. Pure literals only.

VARIANTS = {
    "T1087.001": [
        ("net_user_enum", "net.exe user",
         r"^net1?(\.exe)?\s+user\s*$", ""),
        ("ps_get_localuser_all", "powershell.exe -c Get-LocalUser | Select-Object Name,Enabled",
         r"^powershell(\.exe)?\s+.*\bget-localuser\s*(\||$)", ""),
        ("wmic_useraccount_get", "wmic.exe useraccount get /ALL",
         r"^wmic(\.exe)?\s+useraccount\s+get\b", ""),
    ],
    "T1087.002": [
        ("net_user_domain_enum", "net.exe user /domain",
         r"^net1?(\.exe)?\s+user\s+/do(main)?\s*$", ""),
        ("adfind_person", "adfind.exe -f (objectcategory=person)",
         r"^adfind(\.exe)?\s+.*-f\s+\"?\(?objectcategory=person", ""),
        ("ps_get_aduser_filter_all", "powershell.exe -c Get-ADUser -Filter * -Properties *",
         r"^powershell(\.exe)?\s+.*\bget-aduser\s+-filter\s+['\"]?\*", ""),
    ],
    "T1087.003": [
        ("mailsniper_gal", "powershell.exe -ep bypass -c Get-GlobalAddressList -ExchHostname mail.corp.example -UserName corp\\jdoe -Password Spring2026! -OutFile gal.txt",
         r"^powershell(\.exe)?\s+.*\bget-globaladdresslist\b", ""),
        ("ps_get_mailbox_unlimited", "powershell.exe -c Get-Mailbox -ResultSize Unlimited | Select-Object PrimarySmtpAddress",
         r"^powershell(\.exe)?\s+.*\bget-mailbox\s+.*-resultsize\s+unlimited", ""),
    ],
    "T1087.004": [
        ("aws_iam_list_users", "aws iam list-users",
         r"^aws\s+iam\s+list-users(\s|$)", ""),
        ("az_ad_user_list", "az ad user list --query [].userPrincipalName",
         r"^az\s+ad\s+user\s+list(\s|$)", ""),
        ("ps_get_azureaduser_all", "powershell.exe -c Get-AzureADUser -All $true",
         r"^powershell(\.exe)?\s+.*\bget-azureaduser\s+-all\s+\$?true", ""),
    ],
    "T1069.001": [
        ("net_localgroup_enum", "net.exe localgroup",
         r"^net1?(\.exe)?\s+localgroup\s*$", ""),
        ("net_localgroup_admins", "net.exe localgroup administrators",
         r"^net1?(\.exe)?\s+localgroup\s+\"?administrators\"?\s*$", ""),
        ("ps_get_localgroup_all", "powershell.exe -c Get-LocalGroup",
         r"^powershell(\.exe)?\s+.*\bget-localgroup\s*(\||$)", ""),
    ],
    "T1069.002": [
        ("net_group_domain_enum", "net.exe group /domain",
         r"^net1?(\.exe)?\s+group\s+/do(main)?\s*$", ""),
        ("net_group_domain_admins", "net.exe group \"Domain Admins\" /domain",
         r"^net1?(\.exe)?\s+group\s+\"?(domain|enterprise) admins\"?\s+/do(main)?\s*$", ""),
        ("adfind_group", "adfind.exe -f (objectcategory=group)",
         r"^adfind(\.exe)?\s+.*-f\s+\"?\(?objectcategory=group", ""),
    ],
    "T1069.003": [
        ("aws_iam_list_groups", "aws iam list-groups",
         r"^aws\s+iam\s+list-groups(\s|$)", ""),
        ("az_ad_group_list", "az ad group list --query [].displayName",
         r"^az\s+ad\s+group\s+list(\s|$)", ""),
        ("ps_get_azureadgroup_all", "powershell.exe -c Get-AzureADGroup -All $true",
         r"^powershell(\.exe)?\s+.*\bget-azureadgroup\s+-all\s+\$?true", ""),
    ],
    "T1518.001": [
        ("wmic_securitycenter2_av", "wmic.exe /Namespace:\\\\root\\SecurityCenter2 Path AntiVirusProduct Get displayName /Format:List",
         r"^wmic(\.exe)?\s+.*securitycenter2.*antivirusproduct", ""),
        ("ps_cim_securitycenter2_av", "powershell.exe -c Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct",
         r"^powershell(\.exe)?\s+.*securitycenter2.*antivirusproduct", ""),
        ("seatbelt_antivirus", "Seatbelt.exe AntiVirus",
         r"^seatbelt(\.exe)?\s+.*\bantivirus\b", ""),
    ],
    "T1518.002": [
        ("ps_service_backup_vendor_sweep", "powershell.exe -c Get-Service | Where-Object {$_.DisplayName -match 'Veeam|Backup Exec|Acronis|Commvault'}",
         r"\b(veeam|acronis|backup ?exec|commvault|arcserve)\|(veeam|acronis|backup ?exec|commvault|arcserve)\b", "SYNTHETIC"),
        ("wmic_product_backup_like", "wmic.exe product where \"name like '%Veeam%'\" get name,version",
         r"^wmic(\.exe)?\s+product\s+where\s+.*like\s+.*%(veeam|acronis|backup ?exec|commvault|arcserve)", "SYNTHETIC"),
    ],
    "T1614.001": [
        ("reg_query_nls_language", "reg.exe query HKLM\\System\\CurrentControlSet\\Control\\Nls\\Language",
         r"^reg(\.exe)?\s+query\s+\"?hklm\\system\\currentcontrolset\\control\\nls\\language\b", ""),
        ("dism_get_intl", "dism.exe /online /get-intl",
         r"^dism(\.exe)?\s+/online\s+/get-intl\b", ""),
    ],
    "T1016.002": [
        ("netsh_wlan_profiles_enum", "netsh.exe wlan show profiles",
         r"^netsh(\.exe)?\s+wlan\s+show\s+profiles?\s*$", ""),
        ("netsh_wlan_key_clear", "netsh.exe wlan show profile name=* key=clear",
         r"^netsh(\.exe)?\s+wlan\s+show\s+profiles?\s+.*key\s*=\s*clear", ""),
        ("linux_nm_psk_grep", "sudo grep -r '^psk=' /etc/NetworkManager/system-connections/",
         r"^sudo\s+grep\s+.*psk=.*/etc/networkmanager/system-connections", ""),
    ],
    "T1497.001": [
        ("dmidecode_vm_vendor_grep", "sudo dmidecode | egrep -i 'manufacturer|product|vendor' | grep -iE 'Oracle|VirtualBox|VMWare|Parallels'",
         r"^(sudo\s+)?dmidecode\b.*\|.*\b(virtualbox|vmware|parallels|qemu)\b", ""),
        ("dmesg_hypervisor_grep", "bash -c dmesg | grep -i -e vmware -e virtualbox -e qemu",
         r"^(ba)?sh\s+-c\s+.*\bdmesg\s*\|\s*grep\b.*\b(vmware|virtualbox|qemu|hypervisor)\b", ""),
        ("ps_wmi_model_vm_match", "powershell.exe -c if((Get-WmiObject Win32_ComputerSystem).Model -match 'Virtual|VMware|VirtualBox'){exit}",
         r"^powershell(\.exe)?\s+.*win32_(computersystem|bios|fan|cachememory)\b.*-match\s+.*\b(vmware|virtualbox|vbox|qemu|virtual)\b", "SYNTHETIC"),
    ],
}

TWINS = {
    "T1087.001": [
        ("net_user_single", "net.exe user jdoe", "lookup of one named local account"),
        ("ps_get_localuser_name", "powershell.exe -c Get-LocalUser -Name jdoe", "check one local account"),
        ("wmic_useraccount_where", "wmic.exe useraccount where name='jdoe' get sid", "resolve one account SID"),
    ],
    "T1087.002": [
        ("net_user_single_domain", "net.exe user jdoe /domain", "helpdesk checks one domain user"),
        ("ps_get_aduser_identity", "powershell.exe -c Get-ADUser -Identity jdoe", "lookup one AD user"),
    ],
    "T1087.003": [
        ("ps_get_mailbox_identity", "powershell.exe -c Get-Mailbox -Identity jdoe", "admin inspects one mailbox"),
    ],
    "T1087.004": [
        ("aws_iam_get_user", "aws iam get-user --user-name jdoe", "inspect one IAM user"),
        ("az_ad_user_show", "az ad user show --id jdoe@corp.example", "inspect one Entra user"),
    ],
    "T1069.001": [
        ("net_localgroup_add", "net.exe localgroup administrators jdoe /add", "admin grants local admin"),
        ("ps_get_localgroup_name", "powershell.exe -c Get-LocalGroup -Name \"Remote Desktop Users\"", "check one local group"),
    ],
    "T1069.002": [
        ("net_group_add_member", "net.exe group \"Helpdesk\" jdoe /add /domain", "admin adds member to a group"),
        ("ps_get_adgroup_identity", "powershell.exe -c Get-ADGroup -Identity Helpdesk", "lookup one AD group"),
    ],
    "T1069.003": [
        ("aws_iam_list_groups_for_user", "aws iam list-groups-for-user --user-name jdoe", "check one user's groups"),
        ("az_ad_group_show", "az ad group show --group Helpdesk", "inspect one Entra group"),
    ],
    "T1518.001": [
        ("sc_query_windefend", "sc.exe query WinDefend", "check one AV service status"),
        ("ps_get_mpcomputerstatus", "powershell.exe -c Get-MpComputerStatus", "admin checks Defender health"),
    ],
    "T1518.002": [
        ("sc_query_veeam", "sc.exe query VeeamBackupSvc", "backup admin checks one service"),
        ("ps_get_service_veeam", "powershell.exe -c Get-Service -Name VeeamBackupSvc", "check one backup service"),
    ],
    "T1614.001": [
        ("control_intl", "control.exe intl.cpl", "user opens region settings"),
        ("dism_get_features", "dism.exe /online /get-features", "admin lists optional features"),
    ],
    "T1016.002": [
        ("netsh_wlan_interfaces", "netsh.exe wlan show interfaces", "user checks Wi-Fi signal"),
        ("netsh_wlan_profile_single", "netsh.exe wlan show profile name=CorpWiFi", "check one profile without key"),
    ],
    "T1497.001": [
        ("dmidecode_memory", "sudo dmidecode -t memory", "admin inventories RAM"),
        ("systemctl_vmtools", "systemctl status vmtoolsd", "admin checks guest tools service"),
        ("ps_wmi_model", "powershell.exe -c (Get-WmiObject Win32_ComputerSystem).Model", "asset inventory of model"),
    ],
}

SKIPPED = {
    "T1016.001": "connectivity checks (ping/curl/Test-NetConnection to an external host) are indistinguishable from benign use without real public-IP-service names, which are disallowed",
    "T1497.002": "user-activity checks (mouse clicks/movement, recent files) are made via in-process API calls, not visible in a command line",
    "T1497.003": "time-based evasion uses in-process sleeps/timer APIs; command-line delays (timeout, ping loopback) are ubiquitous in benign scripts",
}
