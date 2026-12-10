# Third-party notices

## Internal deployment ingress

The container ingress, the entry point Docker Compose publishes on loopback, uses the Debian security-maintained NGINX package under its upstream BSD-style terms. Source and license: `https://nginx.org/LICENSE`. The ingress proxies only to the fixed internal SOCify service, has no database or encryption-key mount, and does not run investigative processing. It must be deployed inside the organization with the organization's inbound TLS and outbound firewall policy.

## MITRE ATT&CK

`data/enterprise-attack-v20.0.json` holds the technique and sub-technique identifiers, names, tactics, descriptions and links of Enterprise ATT&CK v20.0 (released 2026-10-13), extracted from MITRE's published data; the application seeds its local technique catalog from it, and `scripts/load_attack_snapshot.py` loads a STIX bundle an operator downloads from MITRE. © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK is a registered trademark of The MITRE Corporation. Source: `https://attack.mitre.org/` and `https://github.com/mitre-attack/attack-stix-data`. Use and redistribution remain subject to the MITRE ATT&CK Terms of Use (`https://attack.mitre.org/resources/legal-and-branding/terms-of-use/`).

## MITRE D3FEND

Containment actions are labeled with MITRE D3FEND technique identifiers and names (D3-NI, D3-AL, D3-ITF, D3-FR), and AI triage evidence (`socify/triage_knowledge.py`) names the D3FEND techniques that counter the ATT&CK techniques in a case or alert: 24 identifiers and names, checked against `https://d3fend.mitre.org/api/technique/all.json` on 2026-11-28. D3FEND is a trademark of The MITRE Corporation; © The MITRE Corporation. Source: `https://d3fend.mitre.org/`. MITRE grants a non-exclusive, royalty-free license to use D3FEND for research, development and commercial purposes, provided copies reproduce MITRE's copyright designation and the license (`https://d3fend.mitre.org/tou`). The mapping from ATT&CK techniques to D3FEND techniques is SOCify's own selection.

## Living-off-the-land binaries

The list of abused system binaries in `socify/triage_knowledge.py` names Windows binaries whose abuse is documented by the community LOLBAS project (`https://lolbas-project.github.io/`, GPL-3.0). SOCify does not copy LOLBAS content: the descriptions and the ATT&CK technique choices are SOCify's own short text, and binary names are facts.

## Response playbook pack

The eight playbooks in `socify/playbook_pack.py` are SOCify's own text. Their phases follow the incident response life cycle described in NIST SP 800-61 Rev. 3 (a work of the United States government), and they reference MITRE ATT&CK technique identifiers. No text from other playbook collections is included.

## NCA and SAMA control references

`socify/compliance_data/` holds the domain and subdomain names and the text of selected controls of the NCA Essential Cybersecurity Controls (ECC-2:2024) and Cloud Cybersecurity Controls (CCC-2:2024), public documents (TLP: White) of the National Cybersecurity Authority (`https://nca.gov.sa/`); NCA states that the Arabic text is binding. The SAMA Cyber Security Framework entries are SOCify's summaries of control 3.3.15 with a link to the SAMA Rulebook (`https://rulebook.sama.gov.sa/`), which holds the binding text. Arabic text marked as translated is SOCify's.

## NCA Saudi Cybersecurity Workforce Framework

The eight job role codes behind SOCify's nine roles (such as `PD-D-001` and `LWD-L-002`) and their official Arabic and English titles in `socify/roles.py`, `static/autopsy.js` and `static/localization.js` come from the Saudi Cybersecurity Workforce Framework (SCyWF) version 1.5:2026, a public document of the National Cybersecurity Authority (`https://nca.gov.sa/`). Two roles share `PD-D-001`: the title of the first-level analyst is that code's official title with SOCify's own level added ("L1", «من المستوى الأول»). SOCify uses them to name its roles; the framework's text is not reproduced, and the permissions behind each role are SOCify's own.

## CISA Known Exploited Vulnerabilities catalog

SOCify reads the catalog that a team syncs or uploads; it does not ship a copy. CISA publishes the catalog at `https://www.cisa.gov/known-exploited-vulnerabilities-catalog` and states that the data is licensed under CC0 (`https://github.com/cisagov/kev-data`).

## Enrichment providers

SOCify ships no data from these services. When a team enables one, lookups use the operator's own key, and the provider's terms apply to that use:

- VirusTotal (`https://www.virustotal.com/`): lookups only, never uploads. The public API is not for commercial products or services; use a licensed key where that applies.
- AbuseIPDB (`https://www.abuseipdb.com/`): subject to the AbuseIPDB terms and the plan of the key used.
- abuse.ch ThreatFox, URLhaus and MalwareBazaar (`https://abuse.ch/`): an Auth-Key is required. The abuse.ch terms of use say commercial use may need a subscription managed by Spamhaus, and they restrict using the data to train or improve AI products; SOCify does not pass enrichment results to its AI triage.

## python-evtx fixture

`tests/fixtures/windows/sysmon-sample.evtx.b64` is derived from `tests/data/issue_38.evtx` in `williballenthin/python-evtx`, distributed under the Apache License 2.0. The fixture is used solely to verify defensive parsing.

## Python dependencies

Direct runtime dependencies are listed in `requirements.in`; `requirements.txt` pins every runtime package, including transitive ones, with its hashes. Development and test tools are pinned the same way in `requirements-dev.txt`, and the supply-chain evidence tools (the SBOM generator) in `requirements-audit.txt`. Each dependency remains under its own upstream license. CI records the license of every installed package, transitive ones such as pyphen (pulled in by WeasyPrint) included, in the `licenses.json` artifact of each run (`pip-licenses`, alongside the CycloneDX SBOM).

Web and security stack: Flask, Flask-WTF and WTForms (BSD-3-Clause), bcrypt (Apache-2.0), cryptography (Apache-2.0 or BSD-3-Clause), defusedxml (PSF-2.0), gunicorn (MIT) and tzdata (Apache-2.0).

Local defensive processing/reporting dependencies: WeasyPrint (BSD-3-Clause, `https://github.com/Kozea/WeasyPrint`), python-docx (MIT, `https://github.com/python-openxml/python-docx`), python-evtx (Apache-2.0, `https://github.com/williballenthin/python-evtx`), dpkt (BSD-3-Clause, `https://github.com/kbandla/dpkt`), PyYAML (MIT, `https://github.com/yaml/pyyaml`), yara-python (Apache-2.0 binding with the upstream YARA engine's own notices, `https://github.com/VirusTotal/yara-python`), maxminddb (Apache-2.0, `https://github.com/maxmind/MaxMind-DB-Reader-python`), and Pillow (MIT-CMU, `https://github.com/python-pillow/Pillow`), which decodes and checks team logos for report branding and which WeasyPrint also uses. These libraries do not imply an installed GeoIP database, threat feed, YARA rule collection, sandbox, or external VirusTotal integration. Any separately imported intelligence, GeoIP or rule data retains its own license and version requirements.

## Fonts

SOCify ships two font families, self-hosted under the SIL Open Font License 1.1: Kufam for headings and IBM Plex Sans Arabic for all other text. Both come from the Google Fonts repository (`https://github.com/google/fonts/tree/main/ofl/kufam` and `https://github.com/google/fonts/tree/main/ofl/ibmplexsansarabic`). Each license sits beside its font in `static/fonts/`, and the upstream sources and file hashes are recorded in `static/fonts/sources.json` and `static/fonts/manifest.json`. Both Word and PDF reports are rendered from the TrueType instances in `static/fonts/report/`, whose hashes are recorded in `static/fonts/report/manifest.json` (Word embeds them, WeasyPrint draws the PDF with them); printable HTML embeds the WOFF2 files. No request to a font provider is made at runtime.

## Container images and system libraries

The images are built on the official `python:3.12-slim` image (Debian, pinned by digest; Python under the PSF License). The Debian packages added on top keep their own licenses, recorded in each image under `/usr/share/doc/<package>/copyright`: Pango (`libpango-1.0-0`, `libpangoft2-1.0-0`, LGPL-2.0-or-later) and HarfBuzz (`libharfbuzz-subset0`, MIT) for report rendering, `libseccomp2` (LGPL-2.1) and `fontconfig` (MIT-style) in the isolated analysis service, and NGINX (BSD-2-Clause) in the ingress image.

## Development and test tooling

These tools check SOCify and are not part of the running platform: Playwright (Apache-2.0) drives the Chromium browser it downloads (BSD-3-Clause with Chromium's own third-party notices); axe-core 4.14.0 (MPL-2.0), fetched and checked against its published SHA-512 by `tools/fetch_axe_core.py`, runs the accessibility checks; and the browser test image adds `poppler-utils` (GPL-2.0-or-later) to read rendered PDF reports.
