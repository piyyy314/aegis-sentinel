import type { DetectionRule } from '../types/security';

interface BaseTechniqueSpec {
  mitreId: string;
  tactic: string;
  technique: string;
  title: string;
  severity: 'Critical' | 'High' | 'Medium';
  actors: string[];
  targetLog: string;
  eventIds: string[];
  logicSummary: string;
  selectionBlock: string;
}

const CORE_MITRE_TECHNIQUES: BaseTechniqueSpec[] = [
  // Initial Access & Perimeter CVE/RCE/Zero-Day Defenses
  {
    mitreId: 'T1190',
    tactic: 'Initial Access',
    technique: 'Exploit Public-Facing Application (JNDI / Log4Shell / RCE)',
    title: 'JNDI Lookup & Expression Language Injection Probe in HTTP Headers',
    severity: 'Critical',
    actors: ['APT41', 'Sandworm', 'Lazarus Group'],
    targetLog: 'Perimeter WAF & Reverse Proxy HTTP Logs',
    eventIds: ['WAF-400', 'HTTP-500'],
    logicSummary: 'Detects obfuscated ${jndi:ldap/rmi/dns} or SpEL/OGNL payload fragments in User-Agent, X-Api-Version, and URI parameters.',
    selectionBlock: `  selection:\n    http.request.headers|contains|all:\n      - '\${'\n      - 'jndi:'\n  condition: selection`,
  },
  {
    mitreId: 'T1190',
    tactic: 'Initial Access',
    technique: 'Exploit Public-Facing Application (Ivanti / VPN Auth Bypass)',
    title: 'Edge SSL-VPN Appliance Path Traversal & XML External Entity Access',
    severity: 'Critical',
    actors: ['Volt Typhoon', 'Salt Typhoon', 'UNC5221'],
    targetLog: 'Edge VPN Gateway & Syslog',
    eventIds: ['VPN-401', 'SYSLOG-109'],
    logicSummary: 'Alerts on traversal sequences accessing restricted appliance APIs or anomalous Perl/Python spawns from web daemon contexts.',
    selectionBlock: `  selection:\n    url.path|contains:\n      - '/api/v1/totp/user-backup-code/../../'\n      - '/dana-na/'\n  condition: selection`,
  },
  {
    mitreId: 'T1190',
    tactic: 'Initial Access',
    technique: 'Exploit Public-Facing Application (ProxyShell / Exchange SSRF)',
    title: 'Autodiscover SSRF & Backend PowerShell Virtual Directory Abuse',
    severity: 'Critical',
    actors: ['Hafnium', 'Lazarus Group', 'APT28'],
    targetLog: 'IIS Web & Exchange HTTP Proxy Logs',
    eventIds: ['IIS-200', 'IIS-500'],
    logicSummary: 'Identifies chained autodiscover.json SSRF requests attempting unauthorized backend PowerShell session creation.',
    selectionBlock: `  selection:\n    cs-uri-stem|contains|all:\n      - '/autodiscover/autodiscover.json'\n      - '@'\n    cs-uri-query|contains: 'powershell'\n  condition: selection`,
  },
  {
    mitreId: 'T1190',
    tactic: 'Initial Access',
    technique: 'Exploit Public-Facing Application (Prototype Pollution & Node RCE)',
    title: 'JSON Prototype Pollution & NoSQL Operator Injection Attempt',
    severity: 'Critical',
    actors: ['Scattered Spider', 'APT41'],
    targetLog: 'Express WAF & API Gateway Telemetry',
    eventIds: ['WAF-400', 'API-PAYLOAD'],
    logicSummary: 'Blocks __proto__, constructor.prototype, and $-prefixed query operators attempting object tampering or RCE.',
    selectionBlock: `  selection:\n    request.body|contains:\n      - '__proto__'\n      - 'constructor'\n      - '"$gt"'\n  condition: selection`,
  },
  {
    mitreId: 'T1195.002',
    tactic: 'Initial Access',
    technique: 'Supply Chain Compromise: Software Supply Chain (XZ / Backdoor Hooks)',
    title: 'Unexpected Shared Library Preload or RSA_public_decrypt Hook Anomaly',
    severity: 'Critical',
    actors: ['APT29', 'Lazarus Group', 'Supply-Chain Actors'],
    targetLog: 'Linux Auditd & ELF Integrity Sensor',
    eventIds: ['Auditd EXECVE', 'FIM-SHA256'],
    logicSummary: 'Detects unauthorized /etc/ld.so.preload modifications or anomalous sshd child-process invocation via liblzma symbols.',
    selectionBlock: `  selection:\n    file.path|contains: 'ld.so.preload'\n    process.parent.name: 'sshd'\n  condition: selection`,
  },
  {
    mitreId: 'T1566.001',
    tactic: 'Initial Access',
    technique: 'Phishing: Spearphishing Attachment (ISO / LNK / OneNote)',
    title: 'Containerized Archive Attachment Spawning Script Interpreter',
    severity: 'High',
    actors: ['Midnight Blizzard (APT29)', 'Kimsuky', 'FIN7'],
    targetLog: 'Sysmon Event ID 1 & Defender',
    eventIds: ['Sysmon 1', 'Sysmon 11'],
    logicSummary: 'Triggers when Outlook or browser spawns cmd, wscript, mshta, or powershell from mounted ISO/IMG/Temp containers.',
    selectionBlock: `  selection:\n    ParentImage|endswith:\n      - '\\OUTLOOK.EXE'\n      - '\\WINWORD.EXE'\n    Image|endswith:\n      - '\\mshta.exe'\n      - '\\wscript.exe'\n  condition: selection`,
  },
  {
    mitreId: 'T1078.004',
    tactic: 'Initial Access',
    technique: 'Valid Accounts: Cloud Accounts (Token Replay & Impossible Travel)',
    title: 'OAuth Refresh Token Replay Across ASN & Non-Compliant Device Context',
    severity: 'High',
    actors: ['Midnight Blizzard (APT29)', 'Scattered Spider'],
    targetLog: 'Cloud Identity Audit & Entra SignInLogs',
    eventIds: ['SignIn-50126', 'Audit-OAuth'],
    logicSummary: 'Flags legacy protocol or suspicious residential VPN authentication attempts replaying stolen session tokens.',
    selectionBlock: `  selection:\n    authenticationProtocol: 'oauth2'\n    riskLevelDuringSignIn: 'high'\n  condition: selection`,
  },

  // Execution
  {
    mitreId: 'T1059.001',
    tactic: 'Execution',
    technique: 'Command and Scripting Interpreter: PowerShell Encoded Staging',
    title: 'Obfuscated PowerShell Base64 Execution & AMSI Bypass Reflection',
    severity: 'Critical',
    actors: ['APT28', 'FIN7', 'MuddyWater'],
    targetLog: 'PowerShell ScriptBlock Event 4104 & Sysmon 1',
    eventIds: ['PowerShell 4104', 'Sysmon 1'],
    logicSummary: 'Identifies -EncodedCommand invocations combined with AmsiUtils or VirtualProtect reflection strings.',
    selectionBlock: `  selection:\n    ScriptBlockText|contains:\n      - 'AmsiUtils'\n      - 'FromBase64String'\n      - '-enc '\n  condition: selection`,
  },
  {
    mitreId: 'T1059.003',
    tactic: 'Execution',
    technique: 'Command and Scripting Interpreter: Windows Command Shell LOLBins',
    title: 'Living-off-the-Land Proxy Configuration via Netsh Portproxy',
    severity: 'Critical',
    actors: ['Volt Typhoon', 'Salt Typhoon'],
    targetLog: 'Sysmon Event ID 1 & Security 4688',
    eventIds: ['Sysmon 1', 'Security 4688'],
    logicSummary: 'Detects Volt Typhoon style netsh interface portproxy v4tov4 commands establishing covert internal pivot relays.',
    selectionBlock: `  selection:\n    Image|endswith: '\\netsh.exe'\n    CommandLine|contains|all:\n      - 'interface'\n      - 'portproxy'\n      - 'v4tov4'\n  condition: selection`,
  },
  {
    mitreId: 'T1059.004',
    tactic: 'Execution',
    technique: 'Command and Scripting Interpreter: Unix Shell Reverse Tunnel',
    title: 'Interactive /dev/tcp or Python PTY Socket Shell Spawned by Web Service',
    severity: 'Critical',
    actors: ['Volt Typhoon', 'Sandworm', 'APT41'],
    targetLog: 'Linux Auditd SYSCALL/EXECVE',
    eventIds: ['Auditd EXECVE', 'EDR-Linux'],
    logicSummary: 'Detects web or database daemon accounts spawning bash/sh/python sockets targeting outbound ports.',
    selectionBlock: `  selection:\n    user.name: ['www-data', 'nginx', 'node']\n    process.command_line|contains:\n      - '/dev/tcp/'\n      - 'pty.spawn'\n  condition: selection`,
  },
  {
    mitreId: 'T1047',
    tactic: 'Execution',
    technique: 'Windows Management Instrumentation Remote Execution',
    title: 'Remote WMI Process Create Staging Suspicious Binary Execution',
    severity: 'High',
    actors: ['Volt Typhoon', 'APT29', 'Wizard Spider'],
    targetLog: 'Sysmon Event ID 1 & WMI Activity 5861',
    eventIds: ['Sysmon 1', 'WMI 5861'],
    logicSummary: 'Detects wmiprvse.exe spawning cmd.exe, powershell.exe, or rundll32.exe with network staging parameters.',
    selectionBlock: `  selection:\n    ParentImage|endswith: '\\WmiPrvSE.exe'\n    Image|endswith:\n      - '\\cmd.exe'\n      - '\\powershell.exe'\n  condition: selection`,
  },
  {
    mitreId: 'T1204.002',
    tactic: 'Execution',
    technique: 'User Execution: Malicious File (DLL Side-Loading)',
    title: 'Signed Utility Loading Unsigned Side-Loaded DLL from User Writable Path',
    severity: 'High',
    actors: ['APT41', 'Lazarus Group', 'Mustang Panda'],
    targetLog: 'Sysmon Event ID 7 (ImageLoaded)',
    eventIds: ['Sysmon 7'],
    logicSummary: 'Detects signed binaries located in Temp/AppData loading unsigned DLL modules for execution hijacking.',
    selectionBlock: `  selection:\n    Image|contains: '\\AppData\\'\n    Signed: 'false'\n  condition: selection`,
  },

  // Persistence
  {
    mitreId: 'T1053.005',
    tactic: 'Persistence',
    technique: 'Scheduled Task/Job: Scheduled Task Execution',
    title: 'Privileged Scheduled Task Creation Pointing to Temp or Public Directories',
    severity: 'High',
    actors: ['APT28', 'Volt Typhoon', 'FIN7'],
    targetLog: 'Windows Security 4698 & TaskScheduler 106',
    eventIds: ['Security 4698', 'TaskScheduler 106'],
    logicSummary: 'Identifies schtasks /create or COM task creation launching binaries outside Program Files or System32.',
    selectionBlock: `  selection:\n    EventID: 4698\n    TaskContent|contains:\n      - '\\Users\\Public\\'\n      - '\\Windows\\Temp\\'\n  condition: selection`,
  },
  {
    mitreId: 'T1505.003',
    tactic: 'Persistence',
    technique: 'Server Software Component: Web Shell Injection',
    title: 'Web Server Worker Writing Script Extension Inside Public Document Root',
    severity: 'Critical',
    actors: ['Hafnium', 'Volt Typhoon', 'APT41'],
    targetLog: 'Sysmon Event ID 11 & Linux Fanotify',
    eventIds: ['Sysmon 11', 'Auditd OPEN'],
    logicSummary: 'Detects IIS/Nginx/Node processes creating executable .aspx, .jsp, .php, or .mjs handlers in served web roots.',
    selectionBlock: `  selection:\n    Image|endswith:\n      - '\\w3wp.exe'\n      - '\\nginx'\n    TargetFilename|endswith:\n      - '.aspx'\n      - '.jsp'\n  condition: selection`,
  },
  {
    mitreId: 'T1098.001',
    tactic: 'Persistence',
    technique: 'Account Manipulation: Additional Cloud Credentials',
    title: 'Unauthorized Service Principal Secret or Certificate Credential Added',
    severity: 'Critical',
    actors: ['Midnight Blizzard (APT29)', 'Scattered Spider'],
    targetLog: 'Cloud Identity Directory Audit Logs',
    eventIds: ['Directory-UpdateApp'],
    logicSummary: 'Triggers when a new X.509 key credential or client secret is attached to a privileged enterprise application.',
    selectionBlock: `  selection:\n    operationName: 'Update application - Certificates and secrets management'\n    result: 'success'\n  condition: selection`,
  },
  {
    mitreId: 'T1547.001',
    tactic: 'Persistence',
    technique: 'Boot or Logon Autostart Execution: Registry Run Keys',
    title: 'Registry Run/RunOnce Modification Referencing Script Host or Encoded Payload',
    severity: 'Medium',
    actors: ['Lazarus Group', 'Kimsuky', 'Turla'],
    targetLog: 'Sysmon Event ID 13',
    eventIds: ['Sysmon 13'],
    logicSummary: 'Monitors HKLM/HKCU CurrentVersion\\Run modifications pointing to mshta, regsvr32, or rundll32.',
    selectionBlock: `  selection:\n    TargetObject|contains: '\\CurrentVersion\\Run'\n    Details|contains:\n      - 'regsvr32'\n      - 'mshta'\n  condition: selection`,
  },

  // Privilege Escalation
  {
    mitreId: 'T1068',
    tactic: 'Privilege Escalation',
    technique: 'Exploitation for Privilege Escalation (Dirty Pipe / OverlayFS / Kernel)',
    title: 'Non-Root Process Modifying Read-Only Setuid Binary or OverlayFS Upperdir',
    severity: 'Critical',
    actors: ['Sandworm', 'APT28', 'Lazarus Group'],
    targetLog: 'Linux Auditd & eBPF LSM Sensor',
    eventIds: ['Auditd SYSCALL', 'LSM-BPRM'],
    logicSummary: 'Detects CVE-2022-0847/CVE-2023-0386 style pipe splice or overlayfs user-namespace privilege escalations.',
    selectionBlock: `  selection:\n    syscall: ['splice', 'unshare']\n    uid|ne: 0\n    euid: 0\n  condition: selection`,
  },
  {
    mitreId: 'T1548.002',
    tactic: 'Privilege Escalation',
    technique: 'Abuse Elevation Control Mechanism: Bypass UAC (Fodhelper / Eventvwr)',
    title: 'Auto-Elevated Binary Reading Hijacked ms-settings Registry Handler',
    severity: 'High',
    actors: ['FIN7', 'APT41', 'MuddyWater'],
    targetLog: 'Sysmon Event ID 1 & 13',
    eventIds: ['Sysmon 1', 'Sysmon 13'],
    logicSummary: 'Alerts on fodhelper.exe or computerdefaults.exe launching elevated shells via HKCU ms-settings shell open hijacking.',
    selectionBlock: `  selection:\n    ParentImage|endswith: '\\fodhelper.exe'\n    IntegrityLevel: 'High'\n  condition: selection`,
  },
  {
    mitreId: 'T1611',
    tactic: 'Privilege Escalation',
    technique: 'Escape to Host (Container Runtime Socket / Privileged Pod Mount)',
    title: 'Container Launching With Host PID Namespace or Docker Socket Mount',
    severity: 'Critical',
    actors: ['TeamTNT', 'APT41', 'Kinsing'],
    targetLog: 'Kubernetes Audit & Docker Daemon Events',
    eventIds: ['K8s-PodCreate', 'Docker-Run'],
    logicSummary: 'Prevents container breakout attempts mounting /var/run/docker.sock or requesting CAP_SYS_ADMIN.',
    selectionBlock: `  selection:\n    spec.containers.securityContext.privileged: true\n    hostPID: true\n  condition: selection`,
  },

  // Defense Evasion
  {
    mitreId: 'T1055.001',
    tactic: 'Defense Evasion',
    technique: 'Process Injection: Dynamic-link Library Injection & Thread Hijack',
    title: 'Suspicious Cross-Process VirtualAllocEx & CreateRemoteThread into LSASS/Explorer',
    severity: 'Critical',
    actors: ['APT29', 'Turla', 'APT41'],
    targetLog: 'Sysmon Event ID 8 & Event ID 10',
    eventIds: ['Sysmon 8', 'Sysmon 10'],
    logicSummary: 'Detects remote thread creation or process hollowing from unverified executables into protected OS services.',
    selectionBlock: `  selection:\n    EventID: 8\n    TargetImage|endswith:\n      - '\\lsass.exe'\n      - '\\svchost.exe'\n  condition: selection`,
  },
  {
    mitreId: 'T1562.001',
    tactic: 'Defense Evasion',
    technique: 'Impair Defenses: Disable or Modify EDR/AV Security Tools',
    title: 'Security Daemon Service Termination or Tamper Protection Disable Attempt',
    severity: 'Critical',
    actors: ['Sandworm', 'Scattered Spider', 'BlackCat'],
    targetLog: 'System Event ID 7036 & Linux Auditd',
    eventIds: ['System 7036', 'Auditd KILL'],
    logicSummary: 'Alerts immediately when an endpoint detection agent or firewall daemon receives unauthorized stop/kill signals.',
    selectionBlock: `  selection:\n    EventID: 7036\n    ServiceName|contains:\n      - 'WinDefend'\n      - 'Sentinel'\n      - 'auditd'\n  condition: selection`,
  },
  {
    mitreId: 'T1070.001',
    tactic: 'Defense Evasion',
    technique: 'Indicator Removal: Clear Windows/Linux Security Event Logs',
    title: 'Audit Log Truncation via Wevtutil, Clear-EventLog, or Shred',
    severity: 'Critical',
    actors: ['Volt Typhoon', 'Sandworm', 'APT28'],
    targetLog: 'Security Event 1102 & Sysmon 1',
    eventIds: ['Security 1102', 'System 104'],
    logicSummary: 'Detects anti-forensic attempts to erase audit trails; paired with hash-chained immutable remote telemetry.',
    selectionBlock: `  selection:\n    EventID: [1102, 104]\n  condition: selection`,
  },
  {
    mitreId: 'T1027.010',
    tactic: 'Defense Evasion',
    technique: 'Obfuscated Files or Information: Command Obfuscation & Steganography',
    title: 'High-Entropy Decoy Canary Tampering or Packed Binary Payload Injection',
    severity: 'High',
    actors: ['Turla', 'Lazarus Group', 'Equation Group'],
    targetLog: 'Bifrost Anti-Tamper & FIM SHA-256 Vault',
    eventIds: ['BIFROST-ALERT', 'FIM-DRIFT'],
    logicSummary: 'Detects non-system modifications or Shannon entropy shifts on high-entropy decoy vault artifacts.',
    selectionBlock: `  selection:\n    source: 'BIFROST_ANTI_TAMPER'\n    severity: 'critical'\n  condition: selection`,
  },

  // Credential Access
  {
    mitreId: 'T1003.001',
    tactic: 'Credential Access',
    technique: 'OS Credential Dumping: LSASS Memory Access',
    title: 'Non-System Process Reading LSASS Process Memory (0x1010 / 0x1410)',
    severity: 'Critical',
    actors: ['Volt Typhoon', 'APT28', 'APT29', 'FIN7'],
    targetLog: 'Sysmon Event ID 10 (ProcessAccess)',
    eventIds: ['Sysmon 10'],
    logicSummary: 'Detects Mimikatz, comsvcs.dll MiniDump, or nanodump accessing LSASS memory handles.',
    selectionBlock: `  selection:\n    TargetImage|endswith: '\\lsass.exe'\n    GrantedAccess|contains:\n      - '0x1010'\n      - '0x1410'\n      - '0x1fffff'\n  condition: selection`,
  },
  {
    mitreId: 'T1558.003',
    tactic: 'Credential Access',
    technique: 'Steal or Forge Kerberos Tickets: Kerberoasting',
    title: 'TGS Service Ticket Request Using Downgraded RC4-HMAC Encryption (0x17)',
    severity: 'High',
    actors: ['Midnight Blizzard (APT29)', 'Scattered Spider', 'FIN7'],
    targetLog: 'Windows Security Event 4769',
    eventIds: ['Security 4769'],
    logicSummary: 'Detects offline password cracking preparation via RC4 service ticket requests against SPN accounts.',
    selectionBlock: `  selection:\n    EventID: 4769\n    TicketEncryptionType: '0x17'\n    ServiceName|contains: '$'\n  condition: selection`,
  },
  {
    mitreId: 'T1003.003',
    tactic: 'Credential Access',
    technique: 'OS Credential Dumping: NTDS.dit Volume Shadow Copy Extraction',
    title: 'Vssadmin or Ntdsutil Creating Volume Shadow Copy of Active Directory Database',
    severity: 'Critical',
    actors: ['Volt Typhoon', 'APT28', 'Sandworm'],
    targetLog: 'Sysmon Event ID 1 & Security 4688',
    eventIds: ['Sysmon 1', 'Security 4688'],
    logicSummary: 'Detects living-off-the-land extraction of ntds.dit and SYSTEM registry hives from domain controllers.',
    selectionBlock: `  selection:\n    CommandLine|contains:\n      - 'ntdsutil'\n      - 'ifm'\n      - 'create shadow'\n  condition: selection`,
  },

  // Discovery
  {
    mitreId: 'T1087.002',
    tactic: 'Discovery',
    technique: 'Account Discovery: Domain Enumeration & BloodHound LDAP Queries',
    title: 'High-Volume LDAP Object Enumeration Targeting Domain Admin & ACL Attributes',
    severity: 'Medium',
    actors: ['Scattered Spider', 'APT29', 'Volt Typhoon'],
    targetLog: 'AD Security Event 1644 & Zeek LDAP',
    eventIds: ['AD-1644', 'Zeek-LDAP'],
    logicSummary: 'Detects SharpHound/BloodHound automated LDAP sweeps enumerating nTSecurityDescriptor and SPN graphs.',
    selectionBlock: `  selection:\n    ldap.filter|contains:\n      - '(samAccountType=805306368)'\n      - 'servicePrincipalName'\n  condition: selection`,
  },
  {
    mitreId: 'T1046',
    tactic: 'Discovery',
    technique: 'Network Service Discovery (Internal Port Sweep / Lateral Recon)',
    title: 'Host Generating Rapid Sequential SYN Probes Across Internal Subnets',
    severity: 'Medium',
    actors: ['Volt Typhoon', 'APT41', 'Sandworm'],
    targetLog: 'NDR / Zeek Conn & NetFlow Telemetry',
    eventIds: ['Zeek-Conn', 'NetFlow'],
    logicSummary: 'Flags internal endpoints scanning SMB (445), WinRM (5985), RDP (3389), and SSH (22) sequentially.',
    selectionBlock: `  selection:\n    dest.port: [22, 445, 3389, 5985]\n    conn_state: 'S0'\n  condition: selection | count() > 40`,
  },

  // Lateral Movement
  {
    mitreId: 'T1021.002',
    tactic: 'Lateral Movement',
    technique: 'Remote Services: SMB/Windows Admin Shares (PsExec / Impacket)',
    title: 'Administrative Share Execution Dropping Ephemeral Service Binary',
    severity: 'High',
    actors: ['Sandworm', 'APT28', 'Wizard Spider'],
    targetLog: 'Security Event 5140 & System 7045',
    eventIds: ['Security 5140', 'System 7045'],
    logicSummary: 'Correlates ADMIN$/C$ share access with immediate remote service installation from temporary filenames.',
    selectionBlock: `  selection:\n    ShareName|contains: 'ADMIN$'\n    RelativeTargetName|endswith: '.exe'\n  condition: selection`,
  },
  {
    mitreId: 'T1550.002',
    tactic: 'Lateral Movement',
    technique: 'Use Alternate Authentication Material: Pass-the-Hash / Overpass-the-Hash',
    title: 'Network Type 3 NTLM Logon Without Prior Kerberos TGT Exchange',
    severity: 'High',
    actors: ['APT28', 'Lazarus Group', 'FIN7'],
    targetLog: 'Windows Security Event 4624',
    eventIds: ['Security 4624'],
    logicSummary: 'Detects suspicious Seclogo/NewCredentials NTLM logons originating from non-administrative workstations.',
    selectionBlock: `  selection:\n    EventID: 4624\n    LogonType: 9\n    AuthenticationPackageName: 'Negotiate'\n  condition: selection`,
  },

  // Collection & Exfiltration
  {
    mitreId: 'T1114.002',
    tactic: 'Collection',
    technique: 'Email Collection: Remote Email Collection via Graph API',
    title: 'Automated MailItemsAccessed Bulk Read by Newly Registered OAuth App',
    severity: 'High',
    actors: ['Midnight Blizzard (APT29)', 'Storm-0558'],
    targetLog: 'Cloud Unified Audit Log (Exchange)',
    eventIds: ['Exchange-MailItemsAccessed'],
    logicSummary: 'Detects APT29-style OAuth application exfiltration targeting executive and security team mailboxes.',
    selectionBlock: `  selection:\n    Operation: 'MailItemsAccessed'\n    AppId|ne: 'known-sync-client'\n  condition: selection`,
  },
  {
    mitreId: 'T1048.003',
    tactic: 'Exfiltration',
    technique: 'Exfiltration Over Unencrypted Non-C2 Protocol (DNS Tunneling)',
    title: 'High-Entropy Subdomain TXT/A Query Burst Indicative of DNS Exfiltration',
    severity: 'High',
    actors: ['Turla', 'OilRig (APT34)', 'MuddyWater'],
    targetLog: 'DNS Resolver & Zeek DNS Logs',
    eventIds: ['Zeek-DNS', 'DNS-Query'],
    logicSummary: 'Flags DNS queries with >52-char base32/hex encoded labels and elevated NXDOMAIN/TXT entropy.',
    selectionBlock: `  selection:\n    dns.question.name|re: '^[a-f0-9A-Z]{48,}\\.'\n    dns.question.type: ['TXT', 'NULL']\n  condition: selection`,
  },

  // Command and Control & Crypto/Stealth
  {
    mitreId: 'T1090.002',
    tactic: 'Command and Control',
    technique: 'Proxy: External Proxy / SOHO Router Botnet Relay',
    title: 'Multi-Hop Covert Tunnel Relay Through Edge Appliance or Compromised SOHO Node',
    severity: 'Critical',
    actors: ['Volt Typhoon', 'Salt Typhoon', 'KV-Botnet'],
    targetLog: 'Perimeter NetFlow & TLS JA3 Telemetry',
    eventIds: ['NetFlow-Ingress', 'JA3-Mismatch'],
    logicSummary: 'Detects Salt/Volt Typhoon operational relay box (ORB) forwarding loops masquerading as domestic traffic.',
    selectionBlock: `  selection:\n    tls.ja3.anomaly: true\n    network.direction: 'relay'\n  condition: selection`,
  },
  {
    mitreId: 'T1557',
    tactic: 'Credential Access',
    technique: 'Adversary-in-the-Middle: Harvest-Now-Decrypt-Later Classical TLS Downgrade',
    title: 'External Client Negotiating Classical RSA/P-256 Without Hybrid ML-KEM Extension',
    severity: 'High',
    actors: ['Nation-State SIGINT Collectors', 'Salt Typhoon'],
    targetLog: 'TLS Termination Gateway & OpenSSL Telemetry',
    eventIds: ['TLS-Handshake', 'PQC-Downgrade'],
    logicSummary: 'Flags TLS 1.2 or non-PQC TLS 1.3 cipher negotiations exposing mission traffic to future quantum decryption.',
    selectionBlock: `  selection:\n    tls.version: ['TLSv1.2', 'TLSv1.1']\n    tls.kex_group|not_contains: 'MLKEM'\n  condition: selection`,
  },

  // Impact
  {
    mitreId: 'T1486',
    tactic: 'Impact',
    technique: 'Data Encrypted for Impact (Ransomware & Master Boot Wipe)',
    title: 'Rapid File Rename Surge Combined With Shadow Copy Deletion',
    severity: 'Critical',
    actors: ['Sandworm', 'Scattered Spider', 'BlackCat', 'LockBit'],
    targetLog: 'FIM Core, Sysmon 1 & EDR File Telemetry',
    eventIds: ['Sysmon 1', 'FIM-BURST'],
    logicSummary: 'Detects destructive encryption/wiper activity (HermeticWiper, CaddyWiper, ALPHV) and isolates the host.',
    selectionBlock: `  selection:\n    CommandLine|contains:\n      - 'vssadmin delete shadows'\n      - 'wbadmin delete catalog'\n  condition: selection`,
  },
  {
    mitreId: 'T1499.004',
    tactic: 'Impact',
    technique: 'Endpoint Denial of Service: HTTP/2 Rapid Reset (CVE-2023-44487)',
    title: 'Burst RST_STREAM Frame Flood Exhausting Reverse Proxy Worker Threads',
    severity: 'High',
    actors: ['DDoS Botnets', 'Sandworm', 'Killnet'],
    targetLog: 'Ingress Proxy & Express Rate Guard',
    eventIds: ['HTTP2-RST', 'API_RATE_GUARD'],
    logicSummary: 'Enforces strict stream concurrency caps and sliding-window rate limits against HTTP/2 Rapid Reset floods.',
    selectionBlock: `  selection:\n    http.version: '2.0'\n    http2.rst_stream_rate|gt: 250\n  condition: selection`,
  },
];

interface EnvironmentSensorProfile {
  suffix: string;
  platformLabel: string;
  logAppend: string;
  eventTag: string;
  severityAdjust?: 'Critical' | 'High' | 'Medium';
  cveFocus: string;
}

const ENVIRONMENT_PROFILES: EnvironmentSensorProfile[] = [
  {
    suffix: 'WIN-EDR',
    platformLabel: 'Windows Enterprise Endpoint',
    logAppend: 'Sysmon + Defender Telemetry',
    eventTag: 'WinEvent-EDR',
    cveFocus: 'Windows Kernel & AD Zero-Day Coverage',
  },
  {
    suffix: 'LNX-AUDIT',
    platformLabel: 'Linux Server & Auditd',
    logAppend: 'Linux Auditd + eBPF LSM',
    eventTag: 'Auditd-eBPF',
    cveFocus: 'POSIX/OpenSSH/glibc Hardening',
  },
  {
    suffix: 'K8S-MESH',
    platformLabel: 'Kubernetes & Container Mesh',
    logAppend: 'K8s Audit + Falco Runtime',
    eventTag: 'K8s-Falco',
    cveFocus: 'Container Breakout & Workload Isolation',
  },
  {
    suffix: 'CLD-IAM',
    platformLabel: 'Cloud Control Plane & IAM',
    logAppend: 'CloudTrail + Entra Audit',
    eventTag: 'Cloud-IAM',
    cveFocus: 'Token Replay & Federated Identity Abuse',
  },
  {
    suffix: 'WAF-EDGE',
    platformLabel: 'Edge Reverse Proxy & WAF',
    logAppend: 'Express WAF + Envoy Ingress',
    eventTag: 'WAF-L7',
    cveFocus: 'CVE/RCE/JNDI/SSTI HTTP Perimeter Guard',
  },
  {
    suffix: 'NDR-PCAP',
    platformLabel: 'Network Detection & Response',
    logAppend: 'Zeek + Suricata + JA3/TLS',
    eventTag: 'Zeek-NDR',
    cveFocus: 'Encrypted C2 & ORB Proxy Relay Inspection',
  },
  {
    suffix: 'PQC-HSM',
    platformLabel: 'Crypto Enclave & PQC Gateway',
    logAppend: 'OpenSSL 3.x + Bifrost Vault',
    eventTag: 'Crypto-PQC',
    cveFocus: 'FIPS 203/204 Compliance & Side-Channel Guard',
  },
  {
    suffix: 'VSAT-SAT',
    platformLabel: 'Satellite Uplink & OT Telemetry',
    logAppend: 'VSAT Firmware + RF Link Guard',
    eventTag: 'OT-VSAT',
    cveFocus: 'Aerospace Boot Integrity & RF Spoof Guard',
  },
  {
    suffix: 'SIEM-CORR',
    platformLabel: 'Cross-Domain SIEM Correlation',
    logAppend: 'Hash-Chained Aegis Ledger',
    eventTag: 'SIEM-Chain',
    cveFocus: 'Multi-Stage APT Kill-Chain Correlation',
  },
  {
    suffix: 'MAC-ESF',
    platformLabel: 'macOS EndpointSecurity Framework',
    logAppend: 'Apple ESF + Unified Log',
    eventTag: 'macOS-ESF',
    cveFocus: 'Mach-O Injection & TCC Bypass Guard',
  },
];

function buildMitreDetectionCatalog(): DetectionRule[] {
  const rules: DetectionRule[] = [];
  let seq = 1;

  for (const base of CORE_MITRE_TECHNIQUES) {
    for (const env of ENVIRONMENT_PROFILES) {
      const ruleId = `RULE-${String(seq).padStart(4, '0')}-${base.mitreId.replace('.', '_')}`;
      const actorStr = base.actors.join(', ');
      rules.push({
        id: ruleId,
        title: `[${env.platformLabel}] ${base.title}`,
        mitreId: base.mitreId,
        tactic: base.tactic,
        technique: base.technique,
        actorGroups: base.actors,
        targetLog: `${base.targetLog} · ${env.logAppend}`,
        eventIds: [...base.eventIds, env.eventTag],
        severity: env.severityAdjust ?? base.severity,
        logicSummary: `${base.logicSummary} Tuned for ${env.cveFocus} (${actorStr}).`,
        sigmaSnippet: `id: ${ruleId.toLowerCase()}\ntitle: ${base.title} (${env.suffix})\nstatus: production\ndescription: ${env.cveFocus} | Threat Actors: ${actorStr}\nreferences:\n  - https://attack.mitre.org/techniques/${base.mitreId.replace('.', '/')}/\nlogsource:\n  category: ${env.suffix.toLowerCase()}\n  product: aegis-sentinel\ndetection:\n${base.selectionBlock}\nfalsepositives:\n  - Authorized signed administrative maintenance windows\nlevel: ${base.severity.toLowerCase()}`,
      });
      seq += 1;
    }
  }

  return rules;
}

export const MITRE_DETECTION_RULES: DetectionRule[] = buildMitreDetectionCatalog();
export const MITRE_TACTICS: string[] = Array.from(
  new Set(MITRE_DETECTION_RULES.map((r) => r.tactic).filter((t): t is string => Boolean(t)))
);
export const MITRE_APT_ACTORS: string[] = Array.from(
  new Set(MITRE_DETECTION_RULES.flatMap((r) => r.actorGroups ?? []))
).sort();
