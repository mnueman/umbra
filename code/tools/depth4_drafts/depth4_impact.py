# Impact (TA0040) depth-4 detection content.
# Sources: public SigmaHQ process_creation rules, Atomic Red Team tests,
# MITRE ATT&CK procedure examples, public DFIR / ransomware reporting.
# Network literals: RFC 5737 / 10.x only. Domains: *.example.

VARIANTS = {
    "T1485.001": [
        (
            "T1485.001-aws-s3-lifecycle-expire-1day",
            'aws s3api put-bucket-lifecycle-configuration --bucket corp-backups --lifecycle-configuration \'{"Rules":[{"ID":"cleanup","Status":"Enabled","Filter":{},"Expiration":{"Days":1}}]}\'',
            r'^aws\s+s3api\s+put-bucket-lifecycle-configuration\b.*"Expiration"\s*:\s*\{\s*"Days"\s*:\s*[01]\s*\}',
            "",
        ),
        (
            "T1485.001-aws-s3-lifecycle-noncurrent-1day",
            'aws s3api put-bucket-lifecycle-configuration --bucket corp-backups --lifecycle-configuration \'{"Rules":[{"ID":"v","Status":"Enabled","Filter":{"Prefix":""},"NoncurrentVersionExpiration":{"NoncurrentDays":1}}]}\'',
            r'^aws\s+s3api\s+put-bucket-lifecycle-configuration\b.*"NoncurrentVersionExpiration"\s*:\s*\{\s*"NoncurrentDays"\s*:\s*[01]\s*[,}]',
            "",
        ),
        (
            "T1485.001-az-blob-management-policy-delete-0day",
            'az storage account management-policy create --account-name corpbackups --resource-group rg-prod --policy \'{"rules":[{"enabled":true,"name":"purge","type":"Lifecycle","definition":{"actions":{"baseBlob":{"delete":{"daysAfterModificationGreaterThan":0}}},"filters":{"blobTypes":["blockBlob"]}}}]}\'',
            r'^az\s+storage\s+account\s+management-policy\s+(?:create|update)\b.*"delete"\s*:\s*\{\s*"daysAfter(?:Modification|Creation|LastAccessTime)GreaterThan"\s*:\s*[01]\s*\}',
            "",
        ),
    ],
    "T1491.001": [
        (
            "T1491.001-reg-wallpaper-from-temp",
            'reg.exe add "HKCU\\Control Panel\\Desktop" /v Wallpaper /t REG_SZ /d "C:\\Users\\victim\\AppData\\Local\\Temp\\readme_locked.bmp" /f',
            r'^reg(?:\.exe)?\s+add\s+.*Control Panel\\Desktop.*\s/v\s+Wallpaper\b.*\s/d\s+"?[^"]*(?:\\Temp\\|%temp%|\\Users\\Public\\|\\ProgramData\\)',
            "",
        ),
        (
            "T1491.001-reg-legalnotice-ransom-text",
            'reg.exe add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v LegalNoticeText /t REG_SZ /d "All your files have been encrypted. Contact recover@mail.example to decrypt" /f',
            r'^reg(?:\.exe)?\s+add\s+.*\\Policies\\System.*\s/v\s+LegalNotice(?:Caption|Text)\b.*\s/d\s+.*(?:encrypt|ransom|bitcoin|\bBTC\b|decrypt|your files)',
            "",
        ),
        (
            "T1491.001-powershell-systemparametersinfo-temp-image",
            "powershell.exe -nop -c \"Add-Type -TypeDefinition 'using System.Runtime.InteropServices;public class W{[DllImport(\\\"user32.dll\\\")]public static extern int SystemParametersInfo(int a,int b,string c,int d);}'; [W]::SystemParametersInfo(20,0,\\\"$env:TEMP\\note.bmp\\\",3)\"",
            r'^powershell(?:\.exe)?\b.*SystemParametersInfo\s*\(\s*(?:20|0x14)\s*,.*(?:\$env:TEMP|\\Temp\\|\\AppData\\|\\Users\\Public\\)',
            "SYNTHETIC",
        ),
    ],
    "T1491.002": [
        (
            "T1491.002-bash-overwrite-webroot-hacked-by",
            "bash -c \"echo '<h1>Hacked by xTeam</h1>' > /var/www/html/index.html\"",
            r'(?:hacked|defaced|owned)\s+by\b.*>\s*/(?:var/www|srv/www|usr/share/nginx)/\S*index\.(?:html?|php)',
            "SYNTHETIC",
        ),
        (
            "T1491.002-cmd-copy-staged-page-to-inetpub",
            "cmd.exe /c copy /y C:\\Users\\Public\\deface.html C:\\inetpub\\wwwroot\\index.html",
            r'^cmd(?:\.exe)?\s+/c\s+(?:copy|move|xcopy)\b.*(?:\\Users\\Public\\|\\Temp\\|\\ProgramData\\|\\AppData\\)\S*\s+\S*\\inetpub\\wwwroot\\(?:index|default|iisstart)\.(?:html?|aspx?)',
            "SYNTHETIC",
        ),
    ],
    "T1561.001": [
        (
            "T1561.001-dd-zero-whole-disk",
            "dd if=/dev/zero of=/dev/sda bs=1M status=progress",
            r'^dd\s+(?!.*\bcount=1\b)(?=.*\bif=/dev/(?:zero|u?random)\b)(?=.*\bof=/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+|mmcblk\d+)\b)',
            "",
        ),
        (
            "T1561.001-shred-block-device",
            "shred -n 3 -z -v /dev/sda",
            r'^shred\s+.*\s/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+|mmcblk\d+)\b',
            "",
        ),
        (
            "T1561.001-bash-cat-urandom-to-disk",
            'bash -c "cat /dev/urandom > /dev/sda"',
            r'\bcat\s+/dev/(?:zero|u?random)\s*>\s*/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+|mmcblk\d+)\b',
            "",
        ),
    ],
    "T1561.002": [
        (
            "T1561.002-dd-zero-mbr",
            "dd if=/dev/zero of=/dev/sda bs=512 count=1",
            r'^dd\s+(?=.*\bif=/dev/(?:zero|u?random)\b)(?=.*\bof=/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+|mmcblk\d+)\b)(?=.*\bcount=1\b)',
            "",
        ),
        (
            "T1561.002-wipefs-all-signatures",
            "wipefs -a -f /dev/sda",
            r'^wipefs\b(?=.*(?:\s-a\b|\s-af\b|\s-fa\b|--all\b))(?=.*\s/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+|mmcblk\d+)\b)',
            "",
        ),
        (
            "T1561.002-sgdisk-zap-all",
            "sgdisk --zap-all /dev/nvme0n1",
            r'^sgdisk\s+.*(?:--zap-all\b|\s-Z\b)',
            "",
        ),
    ],
    "T1499.001": [
        (
            "T1499.001-hping3-syn-flood",
            "hping3 -S --flood -p 80 192.0.2.10",
            r'^hping3\b(?=.*(?:\s-S\b|--syn\b))(?=.*--flood\b)',
            "",
        ),
        (
            "T1499.001-hping3-syn-flood-rand-source",
            "hping3 --syn -p 443 --flood --rand-source 203.0.113.5",
            r'^hping3\b(?=.*(?:\s-S\b|--syn\b))(?=.*--rand-source\b)',
            "",
        ),
        (
            "T1499.001-bash-fork-bomb",
            'bash -c ":(){ :|:& };:"',
            r':\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:',
            "",
        ),
    ],
    "T1499.002": [
        (
            "T1499.002-slowloris",
            "slowloris 192.0.2.10 -p 80 -s 1000 --sleeptime 10",
            r'^slowloris\s+\S+.*\s-s\s+\d{3,}',
            "",
        ),
        (
            "T1499.002-slowhttptest-slow-headers",
            "slowhttptest -c 5000 -H -i 10 -r 200 -t GET -u http://www.corp.example/ -x 24 -p 3",
            r'^slowhttptest\b(?=.*\s-[HBRX]\b)(?=.*\s-c\s+\d{3,})',
            "",
        ),
        (
            "T1499.002-goldeneye-http-flood",
            "python3 goldeneye.py http://www.corp.example/ -w 50 -s 500 -m random",
            r'goldeneye\.py\s+https?://',
            "",
        ),
    ],
    "T1498.001": [
        (
            "T1498.001-hping3-udp-flood",
            "hping3 --udp --flood -p 53 198.51.100.7",
            r'^hping3\b(?!.*\s(?:-a|--spoof)\s)(?=.*(?:--udp\b|\s-2\b|--icmp\b|\s-1\b))(?=.*--flood\b)',
            "",
        ),
        (
            "T1498.001-hping3-icmp-flood-large",
            "hping3 -1 --flood -d 1400 192.0.2.10",
            r'^hping3\b(?=.*(?:\s-1\b|--icmp\b))(?=.*--flood\b)(?=.*\s-d\s+\d{3,})',
            "",
        ),
        (
            "T1498.001-ping-flood-max-size",
            "ping -f -s 65500 192.0.2.10",
            r'^ping\b(?=.*\s-f\b)(?=.*\s-s\s*\d{4,5}\b)',
            "",
        ),
    ],
    "T1498.002": [
        (
            "T1498.002-hping3-spoofed-udp-to-reflector",
            "hping3 --udp -a 192.0.2.10 -p 123 --flood 198.51.100.0",
            r'^hping3\b(?=.*\s(?:-a|--spoof)\s+\S+)(?=.*(?:--udp\b|\s-2\b))(?=.*\s-p\s*(?:19|53|123|161|389|1900|11211)\b)',
            "",
        ),
        (
            "T1498.002-nping-spoofed-udp-to-reflector",
            "nping --udp -p 11211 -S 192.0.2.10 --rate 10000 -c 0 198.51.100.0/24",
            r'^nping\b(?=.*\s-S\s+\S+)(?=.*--udp\b)(?=.*\s-p\s*(?:19|53|123|161|389|1900|11211)\b)',
            "SYNTHETIC",
        ),
    ],
    "T1496.001": [
        (
            "T1496.001-xmrig-stratum",
            "xmrig -o stratum+tcp://pool.example.net:3333 -u 4AbCdWalletAddr -p x -k --donate-level 1 --background",
            r'^xmrig(?:\.exe)?\s+.*(?:-o\s+|--url[=\s]+)\S*(?:stratum\+|:\d{4,5}\b)',
            "",
        ),
        (
            "T1496.001-cpuminer-minerd-stratum",
            "minerd -a cryptonight -o stratum+tcp://pool.example.net:3333 -u wallet.worker -p x -t 4",
            r'^(?:minerd|cpuminer)(?:\.exe)?\s+.*stratum\+(?:tcp|ssl|tls)://',
            "",
        ),
        (
            "T1496.001-trex-gpu-stratum",
            "t-rex.exe -a kawpow -o stratum+tcp://pool.example.net:4444 -u RWalletAddr.rig1 -p x",
            r'^t-rex(?:\.exe)?\s+.*stratum\+(?:tcp|ssl|tls)://',
            "",
        ),
    ],
    "T1496.004": [
        (
            "T1496.004-aws-bedrock-delete-invocation-logging",
            "aws bedrock delete-model-invocation-logging-configuration --region us-east-1",
            r'^aws\s+bedrock\s+delete-model-invocation-logging-configuration\b',
            "",
        ),
        (
            "T1496.004-aws-ec2-gpu-fleet-launch",
            "aws ec2 run-instances --image-id ami-0abcdef1234567890 --instance-type p4d.24xlarge --count 20 --user-data file://bootstrap.sh --region us-east-1",
            r'^aws\s+ec2\s+run-instances\b(?=.*--instance-type\s+(?:p[2-5]|g[3-6])\w*\.\d*xlarge\b)(?=.*--count\s+(?:[1-9]\d+)\b)',
            "SYNTHETIC",
        ),
    ],
}

TWINS = {
    "T1485.001": [
        (
            "T1485.001-twin-aws-365day-retention",
            'aws s3api put-bucket-lifecycle-configuration --bucket corp-logs --lifecycle-configuration \'{"Rules":[{"ID":"retention","Status":"Enabled","Filter":{"Prefix":"logs/"},"Expiration":{"Days":365},"NoncurrentVersionExpiration":{"NoncurrentDays":90}}]}\'',
            "Admin sets a normal 1-year retention rule on a log prefix.",
        ),
        (
            "T1485.001-twin-az-90day-delete",
            'az storage account management-policy create --account-name corplogs --resource-group rg-prod --policy \'{"rules":[{"enabled":true,"name":"age-out","type":"Lifecycle","definition":{"actions":{"baseBlob":{"delete":{"daysAfterModificationGreaterThan":90}}},"filters":{"blobTypes":["blockBlob"]}}}]}\'',
            "Standard 90-day blob age-out policy.",
        ),
    ],
    "T1491.001": [
        (
            "T1491.001-twin-reg-wallpaper-windows-web",
            'reg.exe add "HKCU\\Control Panel\\Desktop" /v Wallpaper /t REG_SZ /d "C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg" /f',
            "IT resets wallpaper to the stock Windows image.",
        ),
        (
            "T1491.001-twin-reg-legalnotice-banner",
            'reg.exe add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v LegalNoticeText /t REG_SZ /d "Authorized use only. Activity may be monitored." /f',
            "Corporate logon banner.",
        ),
    ],
    "T1491.002": [
        (
            "T1491.002-twin-bash-deploy-build",
            'bash -c "cp /srv/build/release/index.html /var/www/html/index.html"',
            "Normal site deploy from build output.",
        ),
        (
            "T1491.002-twin-cmd-copy-release",
            "cmd.exe /c copy /y D:\\build\\release\\index.html C:\\inetpub\\wwwroot\\index.html",
            "IIS content deploy from release folder.",
        ),
    ],
    "T1561.001": [
        (
            "T1561.001-twin-dd-iso-to-usb",
            "dd if=ubuntu-24.04-desktop-amd64.iso of=/dev/sdb bs=4M status=progress oflag=sync",
            "Writing an installer ISO to a USB stick.",
        ),
        (
            "T1561.001-twin-shred-single-file",
            "shred -u -z /home/u123/old_key.pem",
            "Securely removing one file, not a device.",
        ),
    ],
    "T1561.002": [
        (
            "T1561.002-twin-dd-mbr-backup",
            "dd if=/dev/sda of=/root/mbr.bak bs=512 count=1",
            "Backing up the MBR (reads disk, writes file).",
        ),
        (
            "T1561.002-twin-wipefs-list",
            "wipefs /dev/sda",
            "Listing filesystem signatures only.",
        ),
        (
            "T1561.002-twin-sgdisk-print",
            "sgdisk --print /dev/nvme0n1",
            "Printing the GPT partition table.",
        ),
    ],
    "T1499.001": [
        (
            "T1499.001-twin-hping3-syn-probe",
            "hping3 -S -p 443 -c 3 192.0.2.10",
            "Three SYN probes to test a firewall rule.",
        ),
    ],
    "T1499.002": [
        (
            "T1499.002-twin-ab-small-loadtest",
            "ab -n 100 -c 5 http://www.corp.example/",
            "Small ApacheBench smoke test.",
        ),
    ],
    "T1498.001": [
        (
            "T1498.001-twin-ping-count",
            "ping -c 4 -s 56 192.0.2.10",
            "Ordinary reachability check.",
        ),
        (
            "T1498.001-twin-hping3-udp-probe",
            "hping3 --udp -p 53 -c 1 198.51.100.53",
            "Single UDP probe to a DNS server.",
        ),
    ],
    "T1498.002": [
        (
            "T1498.002-twin-nping-udp-no-spoof",
            "nping --udp -p 53 -c 1 198.51.100.53",
            "Single unspoofed UDP probe.",
        ),
    ],
    "T1496.001": [
        (
            "T1496.001-twin-stress-ng-benchmark",
            "stress-ng --cpu 4 --timeout 60s --metrics-brief",
            "Planned CPU burn-in/benchmark.",
        ),
        (
            "T1496.001-twin-python-training",
            "python.exe train.py --epochs 10 --gpus 4 --data \\\\fs01.corp.example\\datasets\\imgs",
            "Legitimate GPU training job.",
        ),
    ],
    "T1496.004": [
        (
            "T1496.004-twin-bedrock-get-logging",
            "aws bedrock get-model-invocation-logging-configuration --region us-east-1",
            "Auditor reads Bedrock logging config.",
        ),
        (
            "T1496.004-twin-ec2-single-gpu",
            "aws ec2 run-instances --image-id ami-0abcdef1234567890 --instance-type g5.xlarge --count 1 --region us-east-1",
            "Engineer launches one GPU dev box.",
        ),
    ],
}

SKIPPED = {
    "T1565.001": "Stored data manipulation is file/DB content edits by normal tools; no specific single-cmdline pattern.",
    "T1565.002": "Transmitted data manipulation happens in-flight (MITM/proxy); not visible as a distinctive command line.",
    "T1565.003": "Runtime data manipulation occurs inside process memory/display logic; no command-line signal.",
    "T1499.003": "Application exhaustion floods are expensive app requests indistinguishable from normal clients in one cmdline.",
    "T1499.004": "Application/system exploitation DoS is payload-specific network traffic, not a process command line.",
    "T1496.002": "Bandwidth hijacking (proxyware) only identifiable by commercial product names; generic proxy cmdlines are high-FP.",
    "T1496.003": "SMS pumping is API/web traffic against the victim's SMS service; no host command line.",
}
