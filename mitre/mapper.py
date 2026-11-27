"""
mitre/mapper.py — MITRE ATT&CK Mapping Module
Maps detected reverse engineering patterns and extracted artifacts to MITRE ATT&CK techniques.
"""

import re
from typing import List, Dict, Any

# MITRE ATT&CK rule table
# Format: (Regex pattern, Technique ID, Technique Name, Detection Description)
MITRE_RULES = [
    (
        r'HKCU\\[^\s"\']*(?:Run|RunOnce)|HKLM\\[^\s"\']*(?:Run|RunOnce)',
        "T1547.001",
        "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        "Modifies registry Run/RunOnce keys to achieve persistence across reboots."
    ),
    (
        r'Winlogon\\[^\s"\']*(?:Shell|Userinit)',
        "T1547.004",
        "Boot or Logon Autostart Execution: Winlogon Helper DLL",
        "Configures Winlogon helper DLLs or shell replacements for persistence."
    ),
    (
        r'\b(?:RegSetValue|RegOpenKey|RegCreateKey|RegDeleteValue|RegCloseKey)\b',
        "T1112",
        "Modify Registry",
        "Invokes Windows Registry APIs to manipulate system configurations or persist."
    ),
    (
        r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
        "T1071",
        "Application Layer Protocol: C2 Communication",
        "Contains hardcoded IP address used for external command and control."
    ),
    (
        r'\b[a-zA-Z0-9\-]+\.(?:com|net|org|io|test|ru|cn|tk|xyz|biz|info)\b',
        "T1071",
        "Application Layer Protocol: C2 Communication",
        "Contains hardcoded domain name used for C2 communication or exfiltration."
    ),
    (
        r'0x[0-9a-fA-F]{2}\s*\^|\^\s*0x[0-9a-fA-F]{2}|\bxor\b|\bXOR\b',
        "T1027",
        "Obfuscated Files or Information: XOR Encoding",
        "Employs XOR encoding to conceal strings, configuration, or payload."
    ),
    (
        r'\b(?:base64|b64|b64_decode|base64_decode)\b|"([A-Za-z0-9+/]{8,}={0,2})"',
        "T1140",
        "Deobfuscate/Decode Files or Information",
        "Performs runtime Base64 decoding of embedded assets or commands."
    ),
    (
        r'\[\d+\]\s*=\s*(?:0x[0-9a-fA-F]{1,2}|\'[^\']\')',
        "T1027.002",
        "Software Packing / Obfuscation: Stack Strings",
        "Constructs strings dynamically character-by-character on the stack to evade static string analysis."
    ),
    (
        r'\b(?:socket|connect|send|recv|WSAStartup|inet_addr|htons)\b',
        "T1095",
        "Non-Application Layer Protocol",
        "Utilizes raw socket APIs for direct network traffic generation."
    ),
    (
        r'\b(?:CreateProcess|ShellExecute|WinExec|system|popen)\b',
        "T1059",
        "Command and Scripting Interpreter",
        "Executes external processes or commands via system APIs."
    ),
]


def map_mitre(code: str, iocs: Dict[str, Any] = None) -> List[Dict[str, str]]:
    """
    Analyzes code content and extracted IoCs to map suspicious behaviors to MITRE ATT&CK techniques.
    
    Returns a list of dictionary entries:
    [
        {
            "id": "T1071",
            "technique": "Application Layer Protocol: C2 Communication",
            "behavior": "Contains hardcoded IP address used for external command and control.",
            "url": "https://attack.mitre.org/techniques/T1071/"
        },
        ...
    ]
    """
    seen_ids = set()
    results = []

    # 1. Match code patterns
    for pattern, tid, name, desc in MITRE_RULES:
        if re.search(pattern, code, re.IGNORECASE) and tid not in seen_ids:
            seen_ids.add(tid)
            results.append({
                "id": tid,
                "technique": name,
                "behavior": desc,
                "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"
            })

    # 2. Check extracted IoCs if provided
    if iocs:
        if iocs.get("ips") and "T1071" not in seen_ids:
            seen_ids.add("T1071")
            results.append({
                "id": "T1071",
                "technique": "Application Layer Protocol: C2 Communication",
                "behavior": "Extracted hardcoded IP addresses linked to C2 infrastructure.",
                "url": "https://attack.mitre.org/techniques/T1071/"
            })
        if iocs.get("registry_keys") and "T1547.001" not in seen_ids:
            seen_ids.add("T1547.001")
            results.append({
                "id": "T1547.001",
                "technique": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
                "behavior": "Extracted persistence registry key path.",
                "url": "https://attack.mitre.org/techniques/T1547/001/"
            })

    return results
