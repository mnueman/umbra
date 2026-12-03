"""Pre-measurement review fixes: order-independent rewrites for rules that
missed valid, commonly written command forms (found by flag_first_scan.py)."""
AWSG = r"^aws(\s+--[\w-]+(\s+(?!-)\S+)?)*\s+"
DEV = r"(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+|mmcblk\d+)"
FIXES = {
    ("COLLECTION", "T1560.001", "rar_header_password"): r"^\S*(win)?rar(\.exe)?\b(?=.*\sa\s)(?=.*\s-hp\S+)",
    ("COLLECTION", "T1560.001", "7z_password_encrypt_headers"): r"^\S*7za?(\.exe)?\b(?=.*\sa\s)(?=.*\s-p\S+)",
    ("COLLECTION", "T1560.001", "zip_password_linux"): r"^(\S*[\\/])?zip(\.exe)?\b(?=.*\s-P\s+\S+)",
    ("COLLECTION", "T1213.006", "mysqldump_all_to_temp"):
        r"^\S*mysqldump(\.exe)?\b(?=.*--all-databases)(?=.*(/tmp/|/dev/shm/|/var/tmp/|\\temp\\|\\Users\\Public\\|\\ProgramData\\))",
    ("COLLECTION", "T1602.001", "snmpwalk_full_tree"): r"^\S*snmp(bulk)?walk\b(?=.*\s-c\s*\S+).*\s\S+\s+\.?1(\.3(\.6(\.1)?)?)?\s*$",
    ("COLLECTION", "T1602.001", "snmpbulkwalk_root"): r"^\S*snmp(bulk)?walk\b(?=.*\s-c\s*\S+).*\s\S+\s+\.?1(\.3(\.6(\.1)?)?)?\s*$",
    ("LATERAL", "T1021.002", "psexec_remote_with_creds"):
        r"^psexec(64)?(\.exe)?\b(?=.*\s\\\\\S+)(?=.*\s-u\s+\S+)(?=.*\s-p\s+\S+)",
    ("LATERAL", "T1021.001", "cmdkey_termsrv_stored_pass"): r"^cmdkey(\.exe)?\b(?=.*\s/generic:\s*TERMSRV/\S+)(?=.*\s/pass:\S+)",
    ("LATERAL", "T1021.001", "reg_enable_rdp_fdeny"):
        r"^reg(\.exe)?\s+add\b(?=.*Terminal Server)(?=.*fDenyTSConnections)(?=.*\s/d\s+0\b)",
    ("LATERAL", "T1021.006", "winrs_remote_with_creds"): r"^winrs(\.exe)?\b(?=.*\s-r(emote)?:\S+)(?=.*\s-p(assword)?:\S+)",
    ("LATERAL", "T1021.004", "plink_pw_batch"): r"^plink(\.exe)?\b.*\s-pw\s+\S+",
    ("LATERAL", "T1021.004", "ssh_nohostkey_devnull_spread"):
        r"^ssh\b(?=.*StrictHostKeyChecking=no)(?=.*UserKnownHostsFile=/dev/null)",
    ("LATERAL", "T1550.002", "crackmapexec_hash_spray"):
        r"^(crackmapexec|cme|nxc|netexec)\b(?=.*\s-H\s+([0-9a-f]{32}:)?[0-9a-f]{32})",
    ("LATERAL", "T1550.003", "impacket_kerberos_ccache"): r"^impacket-\w+\b(?=.*\s-k\b)(?=.*\s-no-pass\b)",
    ("LATERAL", "T1021.008", "aws_serial_console_push_key"): AWSG + r"ec2-instance-connect\s+send-serial-console-ssh-public-key\b",
    ("IMPACT", "T1491.001", "T1491.001-reg-wallpaper-from-temp"):
        r'^reg(?:\.exe)?\s+add\b(?=.*Control Panel\\Desktop)(?=.*\s/v\s+Wallpaper\b)(?=.*\s/d\s+"?[^"]*(?:\\Temp\\|%temp%|\\Users\\Public\\|\\ProgramData\\))',
    ("IMPACT", "T1491.001", "T1491.001-reg-legalnotice-ransom-text"):
        r'^reg(?:\.exe)?\s+add\b(?=.*\\Policies\\System)(?=.*\s/v\s+LegalNotice(?:Caption|Text)\b)(?=.*\s/d\s+.*(?:encrypt|ransom|bitcoin|\bBTC\b|decrypt|your files))',
    ("IMPACT", "T1561.001", "T1561.001-shred-block-device"): r"^shred\b.*\s/dev/" + DEV + r"\b",
    ("IMPACT", "T1499.002", "T1499.002-slowloris"): r"^slowloris\b(?=.*\s-s\s+\d{3,})",
    ("IMPACT", "T1485.001", "T1485.001-aws-s3-lifecycle-expire-1day"):
        AWSG + r's3api\s+put-bucket-lifecycle-configuration\b.*"Expiration"\s*:\s*\{\s*"Days"\s*:\s*[01]\s*\}',
    ("IMPACT", "T1485.001", "T1485.001-aws-s3-lifecycle-noncurrent-1day"):
        AWSG + r's3api\s+put-bucket-lifecycle-configuration\b.*"NoncurrentVersionExpiration"\s*:\s*\{\s*"NoncurrentDays"\s*:\s*[01]\s*[,}]',
    ("DISCOVERY", "T1069.002", "net_group_domain_admins"):
        r'^net1?(\.exe)?\s+group\b(?!.*\s/(add|del(ete)?)\b)(?=.*\s"?(domain|enterprise) admins"?(\s|$))(?=.*\s/do(main)?\b)',
    ("DISCOVERY", "T1614.001", "dism_get_intl"): r"^dism(\.exe)?\b(?=.*\s/online\b)(?=.*\s/get-intl\b)",
    ("DISCOVERY", "T1087.004", "aws_iam_list_users"): AWSG + r"iam\s+list-users(\s|$)",
    ("DISCOVERY", "T1069.003", "aws_iam_list_groups"): AWSG + r"iam\s+list-groups(\s|$)",
    ("COLLECTION", "T1074.002", "scp_hidden_dir_to_tmp"):
        r"^\S*scp\b.*\s(/tmp|/dev/shm|/var/tmp)/\.\S*\s+\S+@\S+:(/tmp|/dev/shm|/var/tmp)/",
    ("DISCOVERY", "T1087.001", "wmic_useraccount_get"): r"^wmic(\.exe)?(\s+/\S+)*\s+useraccount\s+get\b",
    ("DISCOVERY", "T1518.002", "wmic_product_backup_like"):
        r"^wmic(\.exe)?(\s+/\S+)*\s+product\s+where\s+.*like\s+.*%(veeam|acronis|backup ?exec|commvault|arcserve)",
}
NEW_TWINS = {
    ("COLLECTION", "T1560.001"): [("unzip_with_password", "unzip -P S3cr3t release.zip",
                                   "extracting a password-protected archive (reads, does not create)")],
    ("DISCOVERY", "T1069.002"): [("net_group_da_add_member", "net.exe group \"Domain Admins\" jdoe /add /domain",
                                  "membership change, a different technique (not enumeration)")],
}
# Order-variant forms that MUST fire after the fixes (pinned by tests).
REORDERED_MUST_FIRE = [
    ("Collection", "T1560.001", "rar.exe a -hpS3cr3t! out.rar C:\\Users\\Public\\stage\\*"),
    ("Collection", "T1560.001", "7z.exe a -pinfected C:\\ProgramData\\o.7z C:\\ProgramData\\s\\"),
    ("Collection", "T1560.001", "zip -P S3cr3t -r /tmp/.cache/out.zip /home/jdoe/Documents"),
    ("Collection", "T1213.006", "mysqldump --result-file=/tmp/.db.sql -u root --all-databases"),
    ("Collection", "T1602.001", "snmpwalk -c public -v2c 10.0.0.1 .1"),
    ("Lateral Movement", "T1021.002", "psexec.exe -accepteula \\\\srv01.corp.example -u CORP\\admin -p Summer2026! cmd.exe"),
    ("Lateral Movement", "T1021.001", "cmdkey.exe /pass:Summer2026! /generic:TERMSRV/srv01.corp.example /user:CORP\\admin"),
    ("Lateral Movement", "T1021.001", "reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /d 0 /v fDenyTSConnections /t REG_DWORD /f"),
    ("Lateral Movement", "T1021.006", "winrs.exe -p:Summer2026! -u:CORP\\admin -r:http://srv01.corp.example:5985 cmd.exe"),
    ("Lateral Movement", "T1021.004", "plink.exe -pw Summer2026! -ssh -batch root@10.0.0.5 id"),
    ("Lateral Movement", "T1021.004", "ssh -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no root@10.0.0.7"),
    ("Lateral Movement", "T1550.002", "crackmapexec -u administrator smb 10.0.0.0/24 -H 31d6cfe0d16ae931b73c59d7e0c089c0"),
    ("Lateral Movement", "T1550.003", "impacket-wmiexec -no-pass -k corp.example/admin@srv01.corp.example"),
    ("Lateral Movement", "T1021.008", "aws --region us-east-1 ec2-instance-connect send-serial-console-ssh-public-key --instance-id i-0abc"),
    ("Impact", "T1491.001", "reg.exe add \"HKCU\\Control Panel\\Desktop\" /d \"C:\\Users\\v\\AppData\\Local\\Temp\\r.bmp\" /v Wallpaper /f"),
    ("Impact", "T1561.001", "shred /dev/sda -n 3 -z -v"),
    ("Impact", "T1499.002", "slowloris -s 1000 192.0.2.10 -p 80"),
    ("Impact", "T1485.001", "aws --profile prod s3api put-bucket-lifecycle-configuration --bucket b --lifecycle-configuration '{\"Rules\":[{\"Expiration\":{\"Days\":1}}]}'"),
    ("Discovery", "T1069.002", "net.exe group /domain \"Domain Admins\""),
    ("Discovery", "T1614.001", "dism.exe /get-intl /online"),
    ("Discovery", "T1087.004", "aws --profile prod iam list-users"),
    ("Discovery", "T1069.003", "aws --region us-east-1 --output json iam list-groups"),
    ("Collection", "T1074.002", "scp /tmp/.stage/ jdoe@10.0.0.20:/dev/shm/.s/"),
    ("Discovery", "T1087.001", "wmic.exe /node:10.0.0.5 useraccount get name,sid"),
    ("Discovery", "T1518.002", "wmic.exe /node:10.0.0.5 product where \"name like '%Veeam%'\" get name"),
]
