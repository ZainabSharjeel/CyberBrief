# CyberBrief v2

## AI-Assisted Security Assessment & Reporting Pipeline

CyberBrief v2 is an automated Bash-based security assessment and
reporting pipeline that combines Nmap, Nikto, Nuclei,
Searchsploit/Exploit-DB, and Google Gemini AI. It collects technical
security evidence, correlates potential vulnerabilities, produces
structured risk analysis, and renders a professional HTML report
suitable for both technical and non-technical readers.

> **Authorized-use notice:** Use CyberBrief only against systems you own
> or have explicit permission to assess. It is intended for
> cybersecurity education, authorized testing, and isolated laboratory
> environments.

------------------------------------------------------------------------

## Features

-   Automated five-stage assessment workflow
-   Nmap service and version discovery
-   Nikto web assessment
-   Nuclei template-based vulnerability scanning
-   Searchsploit/Exploit-DB correlation
-   Gemini AI-assisted evidence interpretation
-   Structured JSON AI output
-   Severity-based risk classification
-   Professional self-contained HTML reporting
-   Raw scanner evidence preserved in technical appendices
-   HTML escaping for scanner and AI-generated content
-   Safe fallback when Gemini is unavailable
-   Automatic temporary-file cleanup
-   Single-target and target-file modes

------------------------------------------------------------------------

## Architecture

``` text
Target IP / Domain
        |
        v
+---------------------+
|      CyberBrief     |
|    Bash Controller  |
+----------+----------+
           |
     +-----+-----+----------------+
     |           |                |
     v           v                v
  +------+    +------+         +--------+
  | Nmap |    |Nikto |         | Nuclei |
  +--+---+    +--+---+         +---+----+
     |           |                 |
     +-----------+-----------------+
                 |
                 v
        +------------------+
        |   Searchsploit   |
        |    Correlation   |
        +--------+---------+
                 |
                 v
        +------------------+
        | Evidence         |
        | Collection       |
        +--------+---------+
                 |
                 v
        +------------------+
        |    Gemini AI     |
        | Risk Interpretation|
        +--------+---------+
                 |
                 v
        +------------------+
        | Structured JSON  |
        +--------+---------+
                 |
                 v
        +------------------+
        | HTML Report      |
        | Engine + CSS     |
        +--------+---------+
                 |
                 v
        +------------------+
        | CyberBrief HTML  |
        | Security Report  |
        +------------------+
```

------------------------------------------------------------------------

## Requirements

### Required software

-   Bash
-   Nmap
-   Nikto
-   Nuclei
-   Searchsploit
-   jq
-   curl

### Gemini API

Set the API key before running:

``` bash
export GEMINI_API_KEY="YOUR_API_KEY"
```

The default model is:

``` text
gemini-3.6-flash
```

It can be overridden with:

``` bash
export GEMINI_MODEL="your-model-name"
```

If `GEMINI_API_KEY` is missing, CyberBrief creates a safe fallback
analysis and continues generating the HTML report.

------------------------------------------------------------------------

## Installation

``` bash
cd ~/Desktop/CapstoneProject2
chmod +x cyberbrief_v2.sh
```

Verify the required tools:

``` bash
nmap --version
nikto -Version
nuclei -version
searchsploit --help
jq --version
curl --version
```

------------------------------------------------------------------------

## Usage

### Single IP or domain

``` bash
./cyberbrief_v2.sh -d 192.168.149.130
```

``` bash
./cyberbrief_v2.sh -d example.com
```

### Target file

``` bash
./cyberbrief_v2.sh -f targets.txt
```

### Help

``` bash
./cyberbrief_v2.sh -h
```

------------------------------------------------------------------------

## Assessment Pipeline

### Stage 1 --- Nmap

Nmap performs service and version discovery using:

``` bash
nmap -Pn -sV --version-intensity 2 -T3
```

Both normal text output and XML output are collected. The XML output is
used later for Searchsploit correlation.

### Stage 2 --- Nikto

Nikto performs web security checks against web-related ports identified
from Nmap. A browser-style User-Agent is supplied and the current
implementation uses a maximum assessment time of 10 minutes.

### Stage 3 --- Nuclei

Nuclei checks the target using HTTP and HTTPS URLs for single-target
mode and requests findings across:

``` text
info, low, medium, high, critical
```

### Stage 4 --- Searchsploit

Searchsploit receives the Nmap XML output:

``` bash
searchsploit --nmap "$NMAP_XML"
```

The resulting matches are treated as **potential exploit/database
correlations**, not proof that the target is exploitable.

### Stage 5 --- Gemini AI

Gemini receives selected Nmap, Nikto, Nuclei, and Searchsploit evidence.
It converts the evidence into a structured JSON report.

The AI is explicitly instructed not to invent:

-   CVEs
-   ports
-   services
-   versions
-   endpoints
-   exploits
-   successful compromises
-   data theft
-   code execution

It must distinguish confirmed findings from observations and
unconfirmed/version-based findings.

------------------------------------------------------------------------

## AI Report Schema

The generated JSON contains:

``` text
overall_risk
executive_summary
risk_rationale
key_takeaways
findings
technologies
security_observations
remediation
conclusion
limitations
```

Each finding can contain:

``` text
id
title
severity
confidence
status
affected_asset
affected_ports
technology
version
cves
cvss
epss
cisa_kev
sources
description
why_it_matters
attacker_scenario
business_impact
evidence
recommendation
priority
```

This structured approach separates AI interpretation from HTML
rendering.

------------------------------------------------------------------------

## Severity Model

  Severity        Purpose
  --------------- -------------------------------------------------------
  Critical        Extremely serious issue requiring immediate attention
  High            Significant risk requiring prompt remediation
  Medium          Important weakness that should be addressed
  Low             Lower-risk weakness or exposure
  Informational   Observation or useful security information

The HTML report uses distinct severity badges and colors for each level.

------------------------------------------------------------------------

## Risk Calculation and Fallback

CyberBrief prefers the overall risk supplied by the structured Gemini
response.

If the AI response reports `UNKNOWN`, the script falls back to
scanner-derived Nuclei severity counts using this priority:

``` text
CRITICAL
HIGH
MEDIUM
LOW
UNKNOWN
```

This is intended to prevent an AI/API issue from stopping HTML report
generation.

------------------------------------------------------------------------

## HTML Report

Reports are created in:

``` text
./reports/
```

The filename follows:

``` text
cyberbrief_report_<target>_<timestamp>.html
```

Example:

``` text
reports/cyberbrief_report_192_168_149_130_20260816_074112.html
```

The generated report includes:

1.  Summary
2.  Detailed Findings
3.  Open Ports & Services
4.  Technologies Discovered
5.  Security Observations
6.  Remediation Roadmap
7.  Conclusion
8.  Assessment Limitations
9.  Technical Scanner Results
10. Technical Appendix

### Detailed findings include

-   Severity
-   Confidence
-   Status
-   Priority
-   Affected asset
-   Ports
-   Technology and version
-   CVE
-   CVSS
-   EPSS
-   CISA KEV status
-   Detection source
-   Description
-   Why the issue matters
-   Potential attacker scenario
-   Business impact
-   Evidence
-   Recommended remediation

### Remediation roadmap

Recommendations are grouped into:

-   **Immediate:** 0--7 days
-   **Short-term:** 30 days
-   **Long-term:** 90 days

------------------------------------------------------------------------

## Technical Appendix

The HTML report preserves scanner evidence for:

-   Nmap
-   Nikto
-   Nuclei
-   Searchsploit

The raw logs are placed inside expandable HTML sections so the report
remains readable while retaining technical evidence.

------------------------------------------------------------------------

## Evidence Handling

CyberBrief uses scanner output as the evidence source for AI analysis.

The script also escapes untrusted text before inserting it into HTML:

``` bash
html_escape() {
    printf '%s' "${1:-}" | jq -Rs '@html' | sed 's/^"//; s/"$//'
}
```

This reduces the risk of scanner or AI text being interpreted as HTML.

Large logs are truncated before being sent to Gemini:

  Source           Maximum characters
  -------------- --------------------
  Nmap                         30,000
  Nikto                        30,000
  Nuclei                       40,000
  Searchsploit                 20,000

------------------------------------------------------------------------

## Error Handling

CyberBrief is designed to continue the reporting pipeline when
individual components fail.

Examples include:

-   Scanner returns a non-zero exit code
-   No findings are detected
-   Gemini API key is missing
-   Gemini returns invalid JSON
-   Gemini is unavailable
-   Target does not expose web services

When AI analysis is unavailable, the script creates a fallback JSON
object and still attempts to generate the HTML report from scanner
evidence.

Temporary files are stored under:

``` text
/tmp/cyberbrief_<timestamp>
```

and removed automatically on exit.

------------------------------------------------------------------------

## Example Console Output

``` text
[+] Initializing CyberBrief for 192.168.149.130...
[*] Stage 1/5: Nmap service and version discovery...
[*] Stage 2/5: Nikto web assessment...
[*] Stage 3/5: Nuclei vulnerability scan...
[*] Stage 4/5: Searchsploit correlation...
[*] Stage 5/5: Querying Gemini AI for structured security analysis...
[+] Assessment completed successfully!
[+] Report generated: ./reports/cyberbrief_report_192_168_149_130_<timestamp>.html
```

------------------------------------------------------------------------

## Project Structure

``` text
CapstoneProject2/
|
+-- cyberbrief_v2.sh
+-- cyberbrief_v2.backup.sh
+-- cyberbrief.sh
+-- autosec.sh
+-- README.md
+-- debug.log
|
+-- reports/
|   +-- cyberbrief_report_<target>_<timestamp>.html
|   +-- ...
|
+-- security_assessment_report.html
```

------------------------------------------------------------------------

## Target Environment

CyberBrief is suitable for controlled environments such as:

``` text
Kali Linux
     |
     | authorized assessment
     v
+-------------------------+
| Vulnerable Lab VM       |
|                         |
| Metasploitable / DVWA   |
| Isolated test services  |
+-------------------------+
```

The project should be tested only on systems where assessment is
authorized.

------------------------------------------------------------------------

## Limitations

CyberBrief is an automated assessment and reporting pipeline, not a
replacement for a complete manual penetration test.

Current limitations include:

-   Scanner results depend on target accessibility.
-   Nmap may not identify exact software versions in every case.
-   Nikto only assesses reachable web services.
-   Nuclei results depend on its templates and scan configuration.
-   Searchsploit matches do not prove exploitability.
-   Gemini conclusions depend on the evidence supplied to it.
-   AI-generated narrative should be validated before high-impact
    remediation decisions.
-   The tool does not automatically perform exploitation or confirm
    compromise.
-   In the current implementation, Nikto is skipped in target-list mode.

------------------------------------------------------------------------

## Future Improvements

Potential future enhancements include:

1.  PDF report export
2.  Interactive severity charts
3.  CVE enrichment from trusted vulnerability databases
4.  Improved multi-target reporting
5.  Historical assessment comparison
6.  JSON/CSV export
7.  Report search and filtering
8.  Configurable scan profiles
9.  Authentication-aware web assessment
10. Vulnerability-management platform integration
11. Improved technology fingerprinting
12. Custom report branding

------------------------------------------------------------------------

## Responsible Use

CyberBrief is intended for:

-   Cybersecurity education
-   Authorized penetration testing
-   Vulnerability assessment
-   Internal security auditing
-   Controlled laboratory environments
-   Automated security reporting

Do not scan systems without explicit authorization.

------------------------------------------------------------------------

## Technologies Used

-   Bash
-   Nmap
-   Nikto
-   Nuclei
-   Searchsploit / Exploit-DB
-   Google Gemini API
-   jq
-   curl
-   HTML
-   CSS

------------------------------------------------------------------------

## License

Add the project's selected license here.

For an academic project, the following statement can be used:

``` text
This project is developed for academic and authorized security-testing purposes.
```

------------------------------------------------------------------------

## 
**Author**:Zainab Sharjeel
**Project:** CyberBrief v2\
**Type:** AI-Assisted Security Assessment & Reporting Pipeline\
**Environment:** Authorized cybersecurity laboratory / controlled
testing environment
