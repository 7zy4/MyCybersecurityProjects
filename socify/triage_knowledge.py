"""Offline knowledge the AI triage cites as evidence: living-off-the-land binaries seen in an alert or a case, the MITRE
D3FEND defensive techniques that counter the ATT&CK techniques in play, and the case's own static sample findings.

Everything here is local and deterministic: no lookup leaves the platform. The binary list is SOCify's own short text
(names and abuse categories as documented by the community LOLBAS project, which it does not copy); the D3FEND
identifiers and names were checked against d3fend.mitre.org on 2026-11-28 (see THIRD_PARTY_NOTICES.md).
"""

import re
from typing import Any

# Windows binaries that ship with the system and are abused to download, execute, bypass controls or dump credentials.
# Each: ATT&CK techniques it is commonly used for, and what to look at, in SOCify's words.
LOLBINS: dict[str, tuple[tuple[str, ...], str]] = {
    "certutil.exe": (("T1105", "T1140"), "downloads files or decodes Base64 payloads with -urlcache or -decode"),
    "mshta.exe": (("T1218.005",), "runs HTA or inline script from a URL, bypassing application control"),
    "regsvr32.exe": (("T1218.010",), "loads a remote scriptlet with /i:URL scrobj.dll (Squiblydoo)"),
    "rundll32.exe": (("T1218.011",), "executes DLL exports or JavaScript, often from user-writable paths"),
    "bitsadmin.exe": (("T1197", "T1105"), "creates BITS jobs that download or persist a payload"),
    "wmic.exe": (("T1047", "T1220"), "runs processes locally or remotely, or XSL script with /format"),
    "msbuild.exe": (("T1127.001",), "compiles and runs inline C# from a project file"),
    "installutil.exe": (("T1218.004",), "runs code in an assembly's installer class, bypassing allowlisting"),
    "regasm.exe": (("T1218.009",), "runs code in a .NET assembly's registration functions"),
    "regsvcs.exe": (("T1218.009",), "runs code in a .NET assembly's registration functions"),
    "cmstp.exe": (("T1218.003",), "installs a connection profile that runs a command or bypasses UAC"),
    "msiexec.exe": (("T1218.007",), "installs a package from a URL or runs a DLL with /y or /z"),
    "odbcconf.exe": (("T1218.008",), "loads a DLL through a response file or REGSVR action"),
    "forfiles.exe": (("T1202",), "runs a command indirectly to evade command-line monitoring"),
    "pcalua.exe": (("T1202",), "runs a program through the compatibility assistant to evade monitoring"),
    "wscript.exe": (("T1059.005", "T1059.007"), "runs VBScript or JScript files"),
    "cscript.exe": (("T1059.005", "T1059.007"), "runs VBScript or JScript from the console"),
    "schtasks.exe": (("T1053.005",), "creates scheduled tasks for execution or persistence"),
    "at.exe": (("T1053.002",), "schedules commands (legacy) for execution or persistence"),
    "sc.exe": (("T1543.003", "T1569.002"), "creates or starts services that run a payload"),
    "vssadmin.exe": (("T1490",), "deletes shadow copies before ransomware encryption"),
    "wbadmin.exe": (("T1490",), "deletes the backup catalog to stop recovery"),
    "bcdedit.exe": (("T1490",), "disables recovery mode before ransomware encryption"),
    "esentutl.exe": (("T1003.003", "T1105"), "copies locked files such as NTDS.dit or downloads files"),
    "ntdsutil.exe": (("T1003.003",), "creates a copy of the Active Directory database"),
    "comsvcs.dll": (("T1003.001",), "dumps LSASS memory through its MiniDump export"),
    "procdump.exe": (("T1003.001",), "dumps LSASS memory (a signed Sysinternals tool)"),
    "reg.exe": (("T1003.002", "T1112"), "saves the SAM or SYSTEM hive, or changes settings for persistence"),
    "netsh.exe": (("T1686", "T1090"), "opens firewall rules or sets up port forwarding"),
    "nltest.exe": (("T1482",), "enumerates domain trusts and domain controllers"),
    "dsquery.exe": (("T1087.002",), "enumerates domain accounts and groups"),
    "finger.exe": (("T1105",), "fetches a payload over the finger protocol"),
    "curl.exe": (("T1105",), "downloads tools or uploads data from the command line"),
    "powershell.exe": (("T1059.001",), "runs encoded or downloaded script; check for -enc, IEX and DownloadString"),
}
# Binaries whose bare name is also an ordinary word or too short to be distinctive ("failed login at 10:42", "the SC
# team", "check reg settings", "curl request blocked") count only when written with their extension; every other binary
# is recognised by its bare name too. A name that is not there must never become cited evidence.
COMMON_WORD_NAMES = frozenset({"at", "sc", "reg", "finger", "curl"})


def _stem(name: str) -> str:
    return name.rsplit(".", 1)[0]


_EXPLICIT = "|".join(re.escape(name) for name in LOLBINS if _stem(name) in COMMON_WORD_NAMES)
_DISTINCTIVE = "|".join(re.escape(_stem(name)) for name in LOLBINS if _stem(name) not in COMMON_WORD_NAMES)
_LOLBIN_PATTERN = re.compile(rf"(?<![\w.-])(?:(?P<explicit>{_EXPLICIT})|(?P<bare>{_DISTINCTIVE})(?:\.(?:exe|dll))?)(?![\w-])", re.IGNORECASE)
_NAMES = {_stem(name).lower(): name for name in LOLBINS}

# MITRE D3FEND defensive techniques for ATT&CK techniques and their parents (verified identifiers and names).
D3FEND = {
    "D3-PSA": "Process Spawn Analysis",
    "D3-PLA": "Process Lineage Analysis",
    "D3-EAL": "Executable Allowlisting",
    "D3-EDL": "Executable Denylisting",
    "D3-FA": "File Analysis",
    "D3-FH": "File Hashing",
    "D3-NTA": "Network Traffic Analysis",
    "D3-OTF": "Outbound Traffic Filtering",
    "D3-ITF": "Inbound Traffic Filtering",
    "D3-DNSDL": "DNS Denylisting",
    "D3-DNSTA": "DNS Traffic Analysis",
    "D3-MFA": "Multi-factor Authentication",
    "D3-ANET": "Authentication Event Thresholding",
    "D3-UBA": "User Behavior Analysis",
    "D3-NI": "Network Isolation",
    "D3-PT": "Process Termination",
    "D3-AL": "Account Locking",
    "D3-MA": "Message Analysis",
    "D3-SCA": "System Call Analysis",
    "D3-SRA": "Sender Reputation Analysis",
    "D3-CH": "Credential Hardening",
    "D3-SPP": "Strong Password Policy",
    "D3-UAP": "User Account Permissions",
    "D3-RTSD": "Remote Terminal Session Detection",
}
COUNTERS: dict[str, tuple[str, ...]] = {
    "T1059": ("D3-PSA", "D3-PLA", "D3-EAL", "D3-PT"),
    "T1218": ("D3-EAL", "D3-PLA", "D3-PSA"),
    "T1127": ("D3-EAL", "D3-PLA"),
    "T1202": ("D3-PLA", "D3-PSA"),
    "T1047": ("D3-PSA", "D3-RTSD"),
    "T1105": ("D3-NTA", "D3-OTF", "D3-FA"),
    "T1140": ("D3-FA", "D3-FH"),
    "T1197": ("D3-NTA", "D3-PSA"),
    "T1220": ("D3-PSA", "D3-FA"),
    "T1053": ("D3-PLA", "D3-UAP"),
    "T1543": ("D3-PLA", "D3-UAP"),
    "T1569": ("D3-PLA", "D3-PT"),
    "T1003": ("D3-CH", "D3-SCA", "D3-PT"),
    "T1112": ("D3-UAP", "D3-PLA"),
    "T1490": ("D3-PT", "D3-PLA"),
    "T1486": ("D3-PT", "D3-NI", "D3-FA"),
    "T1685": ("D3-UAP", "D3-PLA"),
    "T1686": ("D3-UAP", "D3-PLA"),
    "T1090": ("D3-NTA", "D3-OTF"),
    "T1482": ("D3-UBA", "D3-UAP"),
    "T1087": ("D3-UBA", "D3-UAP"),
    "T1110": ("D3-ANET", "D3-MFA", "D3-AL", "D3-SPP"),
    "T1078": ("D3-UBA", "D3-MFA", "D3-AL"),
    "T1566": ("D3-MA", "D3-SRA", "D3-FA", "D3-DNSDL"),
    "T1190": ("D3-ITF", "D3-NTA", "D3-NI"),
    "T1041": ("D3-OTF", "D3-NTA", "D3-NI"),
    "T1048": ("D3-OTF", "D3-NTA", "D3-DNSTA"),
    "T1071": ("D3-NTA", "D3-DNSTA", "D3-OTF"),
    "T1021": ("D3-RTSD", "D3-UBA", "D3-NI"),
    "T1204": ("D3-FA", "D3-EAL", "D3-PSA"),
    "T1046": ("D3-NTA", "D3-ITF"),
}


def lolbins(text: str) -> list[tuple[str, tuple[str, ...], str]]:
    """The living-off-the-land binaries named in ``text``, each once, in order of appearance."""
    found: list[tuple[str, tuple[str, ...], str]] = []
    for match in _LOLBIN_PATTERN.finditer(text or ""):
        name = _NAMES[_stem(match.group("explicit") or match.group("bare")).lower()]
        if all(name != item[0] for item in found):
            techniques, abuse = LOLBINS[name]
            found.append((name, techniques, abuse))
    return found


def countermeasures(techniques: list[str]) -> list[tuple[str, str, list[str]]]:
    """D3FEND techniques that counter ``techniques`` (by parent technique), with the ATT&CK ids each one covers."""
    covered: dict[str, list[str]] = {}
    for technique in sorted(set(techniques)):
        for defence in COUNTERS.get(technique.split(".", 1)[0], ()):
            covered.setdefault(defence, []).append(technique)
    return [(defence, D3FEND[defence], covered[defence]) for defence in sorted(covered, key=lambda key: (-len(covered[key]), key))]


# Static verdicts that mean risk (autopsy_static_analysis: high_risk from score 65, suspicious from 30).
RISK_VERDICTS = frozenset({"high_risk", "suspicious", "malicious"})
# How the offline triage reads a static finding: from its structured opening, never from the file's own name.
STATIC_RISK = re.compile(r"^(?:static verdict (?:" + "|".join(sorted(RISK_VERDICTS)) + r")\b|(?:static verdict \S+; )?(?:risk \d+/100; )?YARA )")


def static_risk(text: str) -> bool:
    """Whether a static finding written by ``static_finding`` reports a risky verdict or a YARA match."""
    return bool(STATIC_RISK.match(text or ""))


def static_finding(payload: dict[str, Any]) -> str | None:
    """One sample's static analysis as evidence text: verdict, score, YARA rules, flags, then the file it is about.
    ``None`` when it holds none. The facts come first, so nothing in a file name can read as a verdict."""
    rules = [str(match.get("rule")) for match in payload.get("yara_matches") or [] if isinstance(match, dict) and match.get("rule")]
    parts = []
    if payload.get("verdict"):
        parts.append(f"static verdict {payload['verdict']}")
    if payload.get("risk_score") is not None:
        parts.append(f"risk {payload['risk_score']}/100")
    if rules:
        parts.append("YARA " + ", ".join(rules[:8]))
    flags = payload.get("flags")
    if isinstance(flags, list) and flags:
        parts.append("flags " + ", ".join(str(flag) for flag in flags[:6]))
    if payload.get("file_type_observation"):
        parts.append(f"type {payload['file_type_observation']}")
    if not parts:
        return None
    identity = " ".join(str(part) for part in (payload.get("filename"), payload.get("sha256")) if part)
    return "; ".join(parts) + (f" (file {identity})" if identity else "")
