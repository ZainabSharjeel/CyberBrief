#!/usr/bin/env bash
# ============================================================================== 
# CyberBrief v2: AI-Assisted Security Assessment & Reporting Pipeline
# Engines: Nmap, Nikto, Nuclei, Searchsploit & Gemini AI
# Output: PentestTools-inspired, non-technical-friendly HTML report
# ============================================================================== 

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

TARGET=""
INPUT_FILE=""
OUTPUT_DIR="./reports"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
START_EPOCH=$(date +%s)
TEMP_DIR="/tmp/cyberbrief_${TIMESTAMP}"
GEMINI_MODEL="${GEMINI_MODEL:-gemini-3.6-flash}"
AI_JSON_FILE="${TEMP_DIR}/gemini_report.json"

cleanup() { rm -rf "${TEMP_DIR}"; }
trap cleanup EXIT INT TERM

clean_output() {
    if [[ -f "$1" && -s "$1" ]]; then
        sed -r 's/\x1B\[([0-9]{1,2}(;[0-9]{1,2})?)?[mGK]//g' "$1"
    else
        echo "No scan findings or output log was empty."
    fi
}

# Escape untrusted scanner/AI text before placing it into HTML.
html_escape() {
    printf '%s' "${1:-}" | jq -Rs '@html' | sed 's/^"//; s/"$//'
}

# Limit prompt size without discarding the beginning of a log.
read_log_for_ai() {
    local file="$1"; local max_chars="$2"
    if [[ -s "$file" ]]; then
        # IMPORTANT: head comes first so pipefail + set -e cannot abort on
        # tr receiving SIGPIPE when the log is larger than max_chars.
        head -c "$max_chars" "$file" | tr -cd '\11\12\15\40-\176' || true
    else
        echo "No output available."
    fi
}

parse_nmap_ports_html() {
    local nmap_file="$1"
    if [[ ! -s "$nmap_file" ]]; then
        echo "<tr><td colspan='5'>No open ports detected or scan output unavailable.</td></tr>"; return
    fi
    local found=0
    while IFS= read -r line; do
        if [[ "$line" =~ ^([0-9]+/(tcp|udp))[[:space:]]+open[[:space:]]+([^[:space:]]+)[[:space:]]*(.*)$ ]]; then
            found=1
            local pp="${BASH_REMATCH[1]}" svc="${BASH_REMATCH[3]}" ver="${BASH_REMATCH[4]}"
            [[ -z "$ver" ]] && ver="-"
            local epp esvc ever
            epp=$(html_escape "$pp"); esvc=$(html_escape "$svc"); ever=$(html_escape "$ver")
            echo "<tr><td><code>${epp}</code></td><td><span class='status-open'>Open</span></td><td>${esvc}</td><td>${ever}</td><td>Review necessity and exposure</td></tr>"
        fi
    done < "$nmap_file"
    if [[ "$found" -eq 0 ]]; then echo "<tr><td colspan='5'>No open ports identified in scan output.</td></tr>"; fi
    return 0
}

parse_nuclei_findings_html() {
    local nuclei_file="$1"
    if [[ ! -s "$nuclei_file" ]]; then
        echo "<tr><td colspan='5'>No Nuclei template matches identified.</td></tr>"; return
    fi
    local count=0
    while IFS= read -r line; do
        if [[ "$line" =~ ^\[([^\]]+)\][[:space:]]+\[([^\]]+)\][[:space:]]+\[([^\]]+)\][[:space:]]+(.*)$ ]]; then
            count=$((count + 1))
            local id="${BASH_REMATCH[1]}" proto="${BASH_REMATCH[2]}" sev="${BASH_REMATCH[3]}" matched="${BASH_REMATCH[4]}"
            local cls="sev-info"
            case "${sev,,}" in
                critical) cls="sev-critical";; high) cls="sev-high";; medium) cls="sev-medium";; low) cls="sev-low";;
            esac
            echo "<tr><td><code>$(html_escape "$id")</code></td><td><span class='severity-badge ${cls}'>$(html_escape "${sev^^}")</span></td><td>$(html_escape "$proto")</td><td>Matched</td><td><code>$(html_escape "$matched")</code></td></tr>"
        fi
    done < "$nuclei_file"
    if [[ "$count" -eq 0 ]]; then echo "<tr><td colspan='5'>No structured template findings available.</td></tr>"; fi
    return 0
}

# Generate a structured report object. Gemini interprets evidence; CyberBrief renders it.
generate_gemini_report() {
    local nmap_log="$1" nikto_log="$2" nuclei_log="$3" searchsploit_log="$4"
    echo -e "${YELLOW}[*] Stage 5/5: Querying Gemini AI for structured security analysis...${NC}" >&2

    if [[ -z "${GEMINI_API_KEY:-}" ]]; then
        echo -e "${RED}[!] GEMINI_API_KEY is not set; AI section will use a safe fallback.${NC}" >&2
        cat > "$AI_JSON_FILE" <<'JSON'
{"overall_risk":"UNKNOWN","executive_summary":"AI analysis was not generated because GEMINI_API_KEY was not configured.","risk_rationale":"Automated scanner evidence is preserved below. No AI-derived risk conclusion is being asserted.","key_takeaways":[],"findings":[],"technologies":[],"security_observations":[],"remediation":{"immediate":[],"short_term":[],"long_term":[]},"conclusion":"Review the raw scanner evidence and configure Gemini AI for consolidated interpretation.","limitations":["Gemini AI analysis was unavailable for this assessment."]}
JSON
        return 0
    fi

    local log_nmap log_nikto log_nuclei log_searchsploit
    log_nmap=$(read_log_for_ai "$nmap_log" 30000)
    log_nikto=$(read_log_for_ai "$nikto_log" 30000)
    log_nuclei=$(read_log_for_ai "$nuclei_log" 40000)
    log_searchsploit=$(read_log_for_ai "$searchsploit_log" 20000)

    local system_instruction
    system_instruction=$(cat <<'SYS_INSTRUCTION'
You are CyberBrief's senior cybersecurity reporting analyst. Convert scanner evidence into a professional vulnerability assessment report suitable for both security professionals and non-technical decision makers.

NON-NEGOTIABLE EVIDENCE RULES:
1. Treat Nmap, Nikto, Nuclei, and Searchsploit output as the source of truth for detected facts.
2. Never invent a CVE, port, service, version, endpoint, exploit, affected asset, or scanner result.
3. If a fact is not present in the evidence, use "Not available".
4. Preserve scanner-provided severity when it exists. If you infer a severity from evidence that has no severity, mark confidence as "Unconfirmed" and explain the basis.
5. Searchsploit correlation means a potential exploit/database match, NOT proof that the target is exploitable.
6. Version-based detections are not the same as confirmed exploitation.
7. Do not claim successful compromise, data theft, code execution, or business impact unless the supplied evidence actually demonstrates it.
8. Group duplicate detections of the same underlying issue when appropriate, but preserve all affected ports/assets and evidence sources.
9. Use concise, professional language. Avoid fearmongering and unexplained jargon.
10. Every finding must answer: What was found? Why does it matter? What could realistically happen? What should be done?

REPORTING STYLE:
- Explain the issue in plain English first, then provide technical detail.
- Be detailed but readable.
- Recommendations must be concrete and actionable.
- Distinguish confirmed findings from observations and unconfirmed/version-based findings.
- When explaining attacker scenarios, describe plausible outcomes without giving offensive step-by-step instructions.
- The overall risk must be justified by the findings and evidence.
- Do not generate HTML or Markdown. Return only the requested JSON object.
SYS_INSTRUCTION
)

    local user_prompt
    user_prompt="TARGET: ${RAW_TARGET}
ASSESSMENT TYPE: Automated external security assessment

=== NMAP SERVICE DISCOVERY ===
${log_nmap}

=== NIKTO WEB ASSESSMENT ===
${log_nikto}

=== NUCLEI VULNERABILITY RESULTS ===
${log_nuclei}

=== SEARCHSPLOIT EXPLOIT-DB CORRELATION ===
${log_searchsploit}

Create the structured CyberBrief report. Make the executive summary understandable to a non-technical reader while keeping detailed technical evidence for analysts. Findings should be consolidated where appropriate and sorted from highest to lowest risk."

    local schema
    schema=$(cat <<'JSON'
{
  "type":"OBJECT",
  "properties":{
    "overall_risk":{"type":"STRING","description":"Overall risk: CRITICAL, HIGH, MEDIUM, LOW, or UNKNOWN."},
    "executive_summary":{"type":"STRING","description":"A 2-4 paragraph plain-English executive summary of the assessment and its most important risks."},
    "risk_rationale":{"type":"STRING","description":"A concise explanation of why the overall risk level was selected, grounded only in evidence."},
    "key_takeaways":{"type":"ARRAY","items":{"type":"STRING"},"description":"Three to six concise takeaways for a non-technical decision maker."},
    "findings":{"type":"ARRAY","items":{"type":"OBJECT","properties":{
      "id":{"type":"STRING"},
      "title":{"type":"STRING"},
      "severity":{"type":"STRING"},
      "confidence":{"type":"STRING"},
      "status":{"type":"STRING"},
      "affected_asset":{"type":"STRING"},
      "affected_ports":{"type":"ARRAY","items":{"type":"STRING"}},
      "technology":{"type":"STRING"},
      "version":{"type":"STRING"},
      "cves":{"type":"ARRAY","items":{"type":"STRING"}},
      "cvss":{"type":"STRING"},
      "epss":{"type":"STRING"},
      "cisa_kev":{"type":"STRING"},
      "sources":{"type":"ARRAY","items":{"type":"STRING"}},
      "description":{"type":"STRING"},
      "why_it_matters":{"type":"STRING"},
      "attacker_scenario":{"type":"STRING"},
      "business_impact":{"type":"STRING"},
      "evidence":{"type":"STRING"},
      "recommendation":{"type":"STRING"},
      "priority":{"type":"STRING"}
    },"required":["id","title","severity","confidence","status","affected_asset","affected_ports","technology","version","cves","cvss","epss","cisa_kev","sources","description","why_it_matters","attacker_scenario","business_impact","evidence","recommendation","priority"]}},
    "technologies":{"type":"ARRAY","items":{"type":"OBJECT","properties":{"name":{"type":"STRING"},"category":{"type":"STRING"},"version":{"type":"STRING"},"observation":{"type":"STRING"},"risk_level":{"type":"STRING"}},"required":["name","category","version","observation","risk_level"]}},
    "security_observations":{"type":"ARRAY","items":{"type":"OBJECT","properties":{"title":{"type":"STRING"},"severity":{"type":"STRING"},"explanation":{"type":"STRING"},"recommendation":{"type":"STRING"},"source":{"type":"STRING"}},"required":["title","severity","explanation","recommendation","source"]}},
    "remediation":{"type":"OBJECT","properties":{"immediate":{"type":"ARRAY","items":{"type":"STRING"}},"short_term":{"type":"ARRAY","items":{"type":"STRING"}},"long_term":{"type":"ARRAY","items":{"type":"STRING"}}},"required":["immediate","short_term","long_term"]},
    "conclusion":{"type":"STRING","description":"A short professional conclusion for the report."},
    "limitations":{"type":"ARRAY","items":{"type":"STRING"},"description":"Important assessment limitations, uncertainty, and scope caveats supported by the scan configuration or evidence."}
  },
  "required":["overall_risk","executive_summary","risk_rationale","key_takeaways","findings","technologies","security_observations","remediation","conclusion","limitations"]
}
JSON
)

    local payload response ai_text
    payload=$(jq -n \
        --arg sys "$system_instruction" \
        --arg user "$user_prompt" \
        --argjson schema "$schema" \
        '{systemInstruction:{parts:[{text:$sys}]},contents:[{role:"user",parts:[{text:$user}]}],generationConfig:{responseMimeType:"application/json",responseSchema:$schema,maxOutputTokens:30000}}')

    response=$(curl -sS --fail-with-body \
        "https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent" \
        -H "x-goog-api-key: ${GEMINI_API_KEY}" \
        -H 'Content-Type: application/json' \
        -d "$payload" 2>"${TEMP_DIR}/gemini_error.txt" || true)

    ai_text=$(echo "$response" | jq -r '.candidates[0].content.parts[0].text // empty' 2>/dev/null || true)

    if [[ -z "$ai_text" ]] || ! echo "$ai_text" | jq empty >/dev/null 2>&1; then
        echo -e "${RED}[!] Gemini did not return valid structured JSON. Keeping scanner evidence and using fallback analysis.${NC}" >&2
        [[ -s "${TEMP_DIR}/gemini_error.txt" ]] && sed 's/^/[Gemini] /' "${TEMP_DIR}/gemini_error.txt" >&2 || true
        cat > "$AI_JSON_FILE" <<'JSON'
{"overall_risk":"UNKNOWN","executive_summary":"Gemini analysis could not be parsed. The scanner evidence below remains available for manual review.","risk_rationale":"No AI-derived risk conclusion was accepted because the structured Gemini response was unavailable or invalid.","key_takeaways":[],"findings":[],"technologies":[],"security_observations":[],"remediation":{"immediate":[],"short_term":[],"long_term":[]},"conclusion":"Review the technical evidence and rerun the assessment after verifying the Gemini API configuration.","limitations":["Structured Gemini output was unavailable or invalid."]}
JSON
        return 0
    fi
    printf '%s\n' "$ai_text" > "$AI_JSON_FILE"
}

risk_class() {
    case "${1,,}" in
        critical) echo "sev-critical";; high) echo "sev-high";; medium) echo "sev-medium";; low) echo "sev-low";; *) echo "sev-info";;
    esac
}

render_finding_cards() {
    local out=""; local finding
    while IFS= read -r finding; do
        [[ -z "$finding" ]] && continue
        local id title severity confidence status asset ports technology version cves cvss epss kev sources description why attacker impact evidence recommendation priority
        id=$(jq -r '.id' <<<"$finding"); title=$(jq -r '.title' <<<"$finding"); severity=$(jq -r '.severity' <<<"$finding")
        confidence=$(jq -r '.confidence' <<<"$finding"); status=$(jq -r '.status' <<<"$finding"); asset=$(jq -r '.affected_asset' <<<"$finding")
        ports=$(jq -r '.affected_ports | join(", ")' <<<"$finding"); technology=$(jq -r '.technology' <<<"$finding"); version=$(jq -r '.version' <<<"$finding")
        cves=$(jq -r '.cves | join(", ")' <<<"$finding"); cvss=$(jq -r '.cvss' <<<"$finding"); epss=$(jq -r '.epss' <<<"$finding"); kev=$(jq -r '.cisa_kev' <<<"$finding")
        sources=$(jq -r '.sources | join(", ")' <<<"$finding"); description=$(jq -r '.description' <<<"$finding"); why=$(jq -r '.why_it_matters' <<<"$finding")
        attacker=$(jq -r '.attacker_scenario' <<<"$finding"); impact=$(jq -r '.business_impact' <<<"$finding"); evidence=$(jq -r '.evidence' <<<"$finding")
        recommendation=$(jq -r '.recommendation' <<<"$finding"); priority=$(jq -r '.priority' <<<"$finding")
        local cls; cls=$(risk_class "$severity")
        out+="<article class='finding-card'>"
        out+="<div class='finding-head'><div><div class='finding-number'>Finding ${id}</div><h3>$(html_escape "$title")</h3></div><span class='severity-badge ${cls}'>$(html_escape "${severity^^}")</span></div>"
        out+="<div class='finding-meta'><span><b>Confidence:</b> $(html_escape "$confidence")</span><span><b>Status:</b> $(html_escape "$status")</span><span><b>Priority:</b> $(html_escape "$priority")</span></div>"
        out+="<table class='detail-table'><tr><th>Affected asset</th><td>$(html_escape "$asset")</td><th>Port(s)</th><td>$(html_escape "$ports")</td></tr>"
        out+="<tr><th>Technology</th><td>$(html_escape "$technology")</td><th>Version</th><td>$(html_escape "$version")</td></tr>"
        out+="<tr><th>CVE</th><td>$(html_escape "${cves:-Not available}")</td><th>CVSS</th><td>$(html_escape "$cvss")</td></tr>"
        out+="<tr><th>EPSS</th><td>$(html_escape "$epss")</td><th>CISA KEV</th><td>$(html_escape "$kev")</td></tr>"
        out+="<tr><th>Detection source</th><td colspan='3'>$(html_escape "$sources")</td></tr></table>"
        out+="<section class='finding-section'><h4>What was found?</h4><p>$(html_escape "$description")</p></section>"
        out+="<section class='finding-section'><h4>Why does it matter?</h4><p>$(html_escape "$why")</p></section>"
        out+="<section class='finding-section'><h4>What could an attacker potentially do?</h4><p>$(html_escape "$attacker")</p></section>"
        out+="<section class='finding-section business-impact'><h4>Business impact</h4><p>$(html_escape "$impact")</p></section>"
        out+="<section class='finding-section'><h4>Evidence</h4><pre class='evidence'>$(html_escape "$evidence")</pre></section>"
        out+="<section class='finding-section recommendation'><h4>Recommended remediation</h4><p>$(html_escape "$recommendation")</p></section>"
        out+="</article>"
    done < <(jq -c '.findings[]?' "$AI_JSON_FILE")
    if [[ -z "$out" ]]; then out="<div class='notice'>No consolidated AI findings were available. See the raw scanner results in the technical appendix.</div>"; fi
    printf '%s' "$out"
}

render_list() {
    local path="$1"; local out=""; local item
    while IFS= read -r item; do out+="<li>$(html_escape "$item")</li>"; done < <(jq -r "$path[]?" "$AI_JSON_FILE")
    [[ -z "$out" ]] && out="<li>No items reported.</li>"
    printf '%s' "$out"
}

usage() {
    echo -e "${BLUE}Usage:${NC} $0 [-d domain_or_ip] [-f ip_file]"
    echo -e "  -d Target Domain / IP"
    echo -e "  -f File containing list of target IPs"
    echo -e "  GEMINI_MODEL=gemini-3.6-flash can be overridden with an environment variable"
    exit 1
}

while getopts "d:f:h" opt; do
    case "$opt" in d) TARGET="$OPTARG";; f) INPUT_FILE="$OPTARG";; h|*) usage;; esac
done

if [[ -z "$TARGET" && -z "$INPUT_FILE" ]]; then echo -e "${RED}[!] Specify -d or -f.${NC}"; usage; fi

RAW_TARGET="${TARGET:-$INPUT_FILE}"
CLEAN_TARGET=$(echo "${TARGET}" | sed -E 's|^https?://||; s|/.*$||')
mkdir -p "$OUTPUT_DIR" "$TEMP_DIR"
SAFE_TARGET_NAME=$(echo "$CLEAN_TARGET" | sed 's/[^a-zA-Z0-9]/_/g')
HTML_REPORT_FILE="${OUTPUT_DIR}/cyberbrief_report_${SAFE_TARGET_NAME}_${TIMESTAMP}.html"

NMAP_OUT="${TEMP_DIR}/nmap_results.txt"; NMAP_XML="${TEMP_DIR}/nmap_results.xml"; NIKTO_OUT="${TEMP_DIR}/nikto_results.txt"; NUCLEI_OUT="${TEMP_DIR}/nuclei_results.txt"; SEARCHSPLOIT_OUT="${TEMP_DIR}/searchsploit_results.txt"

echo -e "${GREEN}[+] Initializing CyberBrief for ${RAW_TARGET}...${NC}"

echo -e "${YELLOW}[*] Stage 1/5: Nmap service and version discovery...${NC}"
if [[ -n "$CLEAN_TARGET" ]]; then
    nmap -Pn -sV --version-intensity 2 -T3 -oN "$NMAP_OUT" -oX "$NMAP_XML" "$CLEAN_TARGET" >/dev/null 2>&1 || true
elif [[ -f "$INPUT_FILE" ]]; then
    nmap -Pn -sV -T3 -iL "$INPUT_FILE" -oN "$NMAP_OUT" -oX "$NMAP_XML" >/dev/null 2>&1 || true
fi

echo -e "${YELLOW}[*] Stage 2/5: Nikto web assessment...${NC}"
UA_STRING='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
if [[ -n "$CLEAN_TARGET" ]]; then
    OPEN_WEB_PORTS=$(grep -E '([0-9]+)/(tcp).*open.*(http|ssl|https)' "$NMAP_OUT" 2>/dev/null | cut -d'/' -f1 | paste -sd, - || echo '80,443,8080')
    nikto -h "$CLEAN_TARGET" -p "$OPEN_WEB_PORTS" -useragent "$UA_STRING" -ask no -nointeractive -maxtime 10m -o "$NIKTO_OUT" -Format txt >> "$NIKTO_OUT" 2>&1 || true
else
    echo 'Nikto scan skipped: Target list mode.' > "$NIKTO_OUT"
fi

echo -e "${YELLOW}[*] Stage 3/5: Nuclei vulnerability scan...${NC}"
if [[ -n "$CLEAN_TARGET" ]]; then
    nuclei -u "https://${CLEAN_TARGET}" -u "http://${CLEAN_TARGET}" -severity info,low,medium,high,critical -no-color -o "$NUCLEI_OUT" >/dev/null 2>&1 || true
elif [[ -f "$INPUT_FILE" ]]; then
    nuclei -l "$INPUT_FILE" -severity info,low,medium,high,critical -no-color -o "$NUCLEI_OUT" >/dev/null 2>&1 || true
fi

echo -e "${YELLOW}[*] Stage 4/5: Searchsploit correlation...${NC}"
if [[ -s "$NMAP_XML" ]]; then searchsploit --nmap "$NMAP_XML" > "$SEARCHSPLOIT_OUT" 2>&1 || true; else echo 'No open services mapped for Searchsploit lookup.' > "$SEARCHSPLOIT_OUT"; fi

# Keep scanner-derived counts for fallback and for transparency.
CRIT_COUNT=$(grep -ci '\[critical\]' "$NUCLEI_OUT" 2>/dev/null || echo 0)
HIGH_COUNT=$(grep -ci '\[high\]' "$NUCLEI_OUT" 2>/dev/null || echo 0)
MED_COUNT=$(grep -ci '\[medium\]' "$NUCLEI_OUT" 2>/dev/null || echo 0)
LOW_COUNT=$(grep -ci '\[low\]' "$NUCLEI_OUT" 2>/dev/null || echo 0)
INFO_COUNT=$(grep -ci '\[info\]' "$NUCLEI_OUT" 2>/dev/null || echo 0)

# Gemini analysis happens after all evidence is collected.
# Never allow an AI/parser problem to prevent the HTML report from being written.
if ! generate_gemini_report "$NMAP_OUT" "$NIKTO_OUT" "$NUCLEI_OUT" "$SEARCHSPLOIT_OUT"; then
    echo -e "${RED}[!] Gemini/report-analysis stage failed; generating HTML from scanner evidence anyway.${NC}" >&2
    cat > "$AI_JSON_FILE" <<'JSON'
{"overall_risk":"UNKNOWN","executive_summary":"The scanner completed, but AI-assisted analysis was unavailable. The technical scanner evidence remains available in this report.","risk_rationale":"No AI-derived risk conclusion was accepted.","key_takeaways":[],"findings":[],"technologies":[],"security_observations":[],"remediation":{"immediate":[],"short_term":[],"long_term":[]},"conclusion":"Review the technical scanner evidence and rerun AI analysis after resolving the API configuration or connectivity issue.","limitations":["AI-assisted analysis was unavailable or failed during this assessment."]}
JSON
fi

# Prefer consolidated AI severity counts when valid; otherwise retain Nuclei counts.
if jq -e '.findings and (.findings|type=="array")' "$AI_JSON_FILE" >/dev/null 2>&1; then
    AI_CRIT_COUNT=$(jq '[.findings[] | select((.severity|ascii_upcase)=="CRITICAL")] | length' "$AI_JSON_FILE")
    AI_HIGH_COUNT=$(jq '[.findings[] | select((.severity|ascii_upcase)=="HIGH")] | length' "$AI_JSON_FILE")
    AI_MED_COUNT=$(jq '[.findings[] | select((.severity|ascii_upcase)=="MEDIUM")] | length' "$AI_JSON_FILE")
    AI_LOW_COUNT=$(jq '[.findings[] | select((.severity|ascii_upcase)=="LOW")] | length' "$AI_JSON_FILE")
    AI_INFO_COUNT=$(jq '[.findings[] | select((.severity|ascii_upcase)=="INFO" or (.severity|ascii_upcase)=="INFORMATIONAL")] | length' "$AI_JSON_FILE")
else
    AI_CRIT_COUNT="$CRIT_COUNT"; AI_HIGH_COUNT="$HIGH_COUNT"; AI_MED_COUNT="$MED_COUNT"; AI_LOW_COUNT="$LOW_COUNT"; AI_INFO_COUNT="$INFO_COUNT"
fi

OVERALL_RISK=$(jq -r '.overall_risk // "UNKNOWN"' "$AI_JSON_FILE")
OVERALL_CLASS=$(risk_class "$OVERALL_RISK")
[[ "$OVERALL_RISK" == "UNKNOWN" ]] && { if (( CRIT_COUNT > 0 )); then OVERALL_RISK=CRITICAL; OVERALL_CLASS=sev-critical; elif (( HIGH_COUNT > 0 )); then OVERALL_RISK=HIGH; OVERALL_CLASS=sev-high; elif (( MED_COUNT > 0 )); then OVERALL_RISK=MEDIUM; OVERALL_CLASS=sev-medium; elif (( LOW_COUNT > 0 )); then OVERALL_RISK=LOW; OVERALL_CLASS=sev-low; fi; }

END_EPOCH=$(date +%s)
DURATION_SEC=$((END_EPOCH - START_EPOCH))
START_TIME=$(date -d "@${START_EPOCH}" '+%b %d, %Y / %H:%M:%S %Z')
FINISH_TIME=$(date -d "@${END_EPOCH}" '+%b %d, %Y / %H:%M:%S %Z')

EXEC_SUMMARY=$(jq -r '.executive_summary // "AI summary unavailable."' "$AI_JSON_FILE")
RISK_RATIONALE=$(jq -r '.risk_rationale // "Risk rationale unavailable."' "$AI_JSON_FILE")
CONCLUSION=$(jq -r '.conclusion // "Conclusion unavailable."' "$AI_JSON_FILE")
KEY_TAKEAWAYS_HTML=$(render_list '.key_takeaways')
IMMEDIATE_HTML=$(render_list '.remediation.immediate')
SHORT_HTML=$(render_list '.remediation.short_term')
LONG_HTML=$(render_list '.remediation.long_term')
LIMITATIONS_HTML=$(render_list '.limitations')
FINDING_CARDS=$(render_finding_cards)
NMAP_TABLE_ROWS=$(parse_nmap_ports_html "$NMAP_OUT")
NUCLEI_TABLE_ROWS=$(parse_nuclei_findings_html "$NUCLEI_OUT")

TECH_TABLE_ROWS=$(jq -r '.technologies[]? | "<tr><td>\(.name|@html)</td><td>\(.category|@html)</td><td>\(.version|@html)</td><td>\(.observation|@html)</td><td>\(.risk_level|@html)</td></tr>"' "$AI_JSON_FILE" 2>/dev/null || true)
[[ -z "$TECH_TABLE_ROWS" ]] && TECH_TABLE_ROWS='<tr><td colspan="5">No AI technology inventory was available.</td></tr>'

OBSERVATION_ROWS=$(jq -r '.security_observations[]? | "<tr><td>\(.title|@html)</td><td>\(.severity|@html)</td><td>\(.explanation|@html)</td><td>\(.recommendation|@html)</td><td>\(.source|@html)</td></tr>"' "$AI_JSON_FILE" 2>/dev/null || true)
[[ -z "$OBSERVATION_ROWS" ]] && OBSERVATION_ROWS='<tr><td colspan="5">No additional observations were generated.</td></tr>'

E_TARGET=$(html_escape "$RAW_TARGET")
E_SUMMARY=$(html_escape "$EXEC_SUMMARY"); E_RATIONALE=$(html_escape "$RISK_RATIONALE"); E_CONCLUSION=$(html_escape "$CONCLUSION")
E_START=$(html_escape "$START_TIME"); E_FINISH=$(html_escape "$FINISH_TIME")

cat > "$HTML_REPORT_FILE" <<EOF_HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CyberBrief Security Assessment Report - ${E_TARGET}</title>
<style>
:root{--ink:#24364b;--muted:#6b7785;--line:#dfe5eb;--soft:#f4f7fa;--paper:#fff;--brand:#2f7fb8;----critical:#e11d48;
--high:#f97316;
--medium:#facc15;
--low:#16a34a;
--info:#2563eb;}
*{box-sizing:border-box}body{margin:0;background:#eef2f5;color:var(--ink);font-family:Arial,Helvetica,sans-serif;line-height:1.55}.page{max-width:1120px;margin:28px auto;background:var(--paper);box-shadow:0 2px 12px rgba(25,45,65,.08);padding:34px 42px}.brand{display:flex;justify-content:space-between;align-items:flex-start;border-bottom:3px solid var(--brand);padding-bottom:18px}.brand h1{margin:0;color:#163c5a;font-size:30px}.brand p{margin:5px 0 0;color:var(--muted)}.status{background:#e9f5ea;color:#32743a;border:1px solid #b7d9bb;border-radius:4px;padding:7px 12px;font-weight:700;font-size:13px}.notice{background:#fff7df;border:1px solid #ead39b;padding:14px 16px;margin:18px 0;color:#624d1b}.section-title{font-size:21px;color:#163c5a;border-bottom:1px solid var(--line);padding:10px 0;margin:28px 0 16px}.summary-grid{display:grid;grid-template-columns:1fr 1.3fr 1fr;gap:18px}.box{border:1px solid var(--line);background:#fff}.box-title{font-weight:700;padding:10px 13px;border-bottom:1px solid var(--line);background:#f7f9fb}.box-body{padding:14px}.risk{text-align:center}.risk .label{font-size:13px;color:var(--muted);font-weight:700;text-transform:uppercase}.risk .value{font-size:25px;font-weight:800;margin-top:8px}.sev-critical{color:var(--critical)}.sev-high{color:var(--high)}.sev-medium{color:var(--medium)}.sev-low{color:var(--low)}.sev-info{color:var(--info)}.severity-badge{display:inline-block;border-radius:3px;padding:3px 8px;font-size:11px;font-weight:800;color:#fff}.severity-badge.sev-critical{background:var(--critical)}.severity-badge.sev-high{background:var(--high)}.severity-badge.sev-medium{background:var(--medium)}.severity-badge.sev-low{background:var(--low)}.severity-badge.sev-info{background:var(--info)}.riskbars .bar{height:24px;background:#edf1f4;margin:7px 0;position:relative}.riskbars .fill{height:100%}.riskbars span{position:absolute;left:8px;top:2px;font-size:12px;font-weight:700;color:#263746}.fill.critical{background:#e8b0b0}.fill.high{background:#f2c5a7}.fill.medium{background:#f3d69c}.fill.low{background:#b8d8bc}.fill.info{background:#b7d1e3}.meta{width:100%;border-collapse:collapse;font-size:13px}.meta td{padding:6px 7px;border-bottom:1px solid var(--line)}.meta td:first-child{font-weight:700;color:var(--muted);width:40%}.lead{font-size:15px}.takeaways li,.roadmap li{margin:7px 0}.finding-card{border:1px solid var(--line);margin:22px 0;background:#fff;page-break-inside:avoid}.finding-head{display:flex;justify-content:space-between;align-items:center;background:#f5f8fa;padding:15px 18px;border-bottom:1px solid var(--line)}.finding-number{font-size:12px;color:var(--muted);font-weight:700;text-transform:uppercase}.finding-head h3{margin:2px 0 0;color:#1b5d86;font-size:19px}.finding-meta{display:flex;gap:20px;flex-wrap:wrap;padding:10px 18px;border-bottom:1px solid var(--line);font-size:12px;color:var(--muted)}.detail-table{width:100%;border-collapse:collapse;font-size:12px}.detail-table th,.detail-table td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}.detail-table th{background:#fafbfc;color:var(--muted);width:14%}.finding-section{padding:0 18px}.finding-section h4{font-size:14px;color:#284c67;margin:17px 0 5px}.finding-section p{margin:0 0 14px}.business-impact{background:#fbfcfd;border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding-bottom:4px}.recommendation{border-top:3px solid #b7d9bb;background:#f5fbf6;padding-bottom:16px}.evidence{white-space:pre-wrap;background:#f5f7f9;border:1px solid var(--line);padding:11px;overflow:auto;font-family:monospace;font-size:11px;color:#394956}.data-table{width:100%;border-collapse:collapse;font-size:12px}.data-table th{background:#f1f4f6;text-align:left;color:#475967}.data-table th,.data-table td{border:1px solid var(--line);padding:8px;vertical-align:top}.status-open{color:#32743a;font-weight:800}.appendix details{border:1px solid var(--line);margin:10px 0;background:#fafbfc}.appendix summary{cursor:pointer;padding:10px;font-weight:700;color:#285979}.appendix pre{margin:0;padding:14px;max-height:480px;overflow:auto;background:#17232f;color:#dbe8f1;font-size:11px;white-space:pre-wrap}.footer{margin-top:30px;padding-top:15px;border-top:1px solid var(--line);font-size:11px;color:var(--muted)}
@media(max-width:850px){.page{margin:0;padding:20px}.summary-grid{grid-template-columns:1fr}.brand{display:block}.status{display:inline-block;margin-top:12px}}@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;padding:18mm}.finding-card{break-inside:avoid}.section-title{break-after:avoid}.appendix details{display:block}.appendix details[open] summary{display:none}.appendix pre{max-height:none}}
</style>
</head>
<body><main class="page">
<header class="brand"><div><h1>CyberBrief Security Assessment Report</h1><p>Automated vulnerability assessment with AI-assisted risk interpretation</p><p><strong>Target:</strong> ${E_TARGET}</p></div><span class="status">Assessment Completed</span></header>

<h2 class="section-title">1. Summary</h2>
<div class="summary-grid">
<div class="box risk"><div class="box-title">Overall Risk Level</div><div class="box-body"><div class="label">Overall risk</div><div class="value ${OVERALL_CLASS}">${OVERALL_RISK}</div></div></div>
<div class="box"><div class="box-title">Risk Ratings</div><div class="box-body riskbars">
<div class="bar"><div class="fill critical" style="width:${AI_CRIT_COUNT}0%"></div><span>Critical: ${AI_CRIT_COUNT}</span></div>
<div class="bar"><div class="fill high" style="width:${AI_HIGH_COUNT}0%"></div><span>High: ${AI_HIGH_COUNT}</span></div>
<div class="bar"><div class="fill medium" style="width:${AI_MED_COUNT}0%"></div><span>Medium: ${AI_MED_COUNT}</span></div>
<div class="bar"><div class="fill low" style="width:${AI_LOW_COUNT}0%"></div><span>Low: ${AI_LOW_COUNT}</span></div>
<div class="bar"><div class="fill info" style="width:${AI_INFO_COUNT}0%"></div><span>Informational: ${AI_INFO_COUNT}</span></div>
</div></div>
<div class="box"><div class="box-title">Scan Information</div><div class="box-body"><table class="meta"><tr><td>Start time</td><td>${E_START}</td></tr><tr><td>Finish time</td><td>${E_FINISH}</td></tr><tr><td>Duration</td><td>${DURATION_SEC} seconds</td></tr><tr><td>Tests performed</td><td>4 automated engines + Gemini analysis</td></tr><tr><td>Scan status</td><td><strong class="sev-low">Finished</strong></td></tr></table></div></div>
</div>

<div class="box" style="margin-top:18px"><div class="box-title">Executive Summary</div><div class="box-body lead"><p>${E_SUMMARY}</p></div></div>
<div class="box" style="margin-top:18px"><div class="box-title">Why this risk level?</div><div class="box-body"><p>${E_RATIONALE}</p><h4>Key takeaways</h4><ul class="takeaways">${KEY_TAKEAWAYS_HTML}</ul></div></div>

<h2 class="section-title">2. Detailed Findings</h2>
${FINDING_CARDS}

<h2 class="section-title">3. Open Ports & Services</h2>
<table class="data-table"><thead><tr><th>Port / Protocol</th><th>State</th><th>Service</th><th>Version / Banner</th><th>Security observation</th></tr></thead><tbody>${NMAP_TABLE_ROWS}</tbody></table>

<h2 class="section-title">4. Technologies Discovered</h2>
<table class="data-table"><thead><tr><th>Technology</th><th>Category</th><th>Version</th><th>Security observation</th><th>Risk</th></tr></thead><tbody>${TECH_TABLE_ROWS}</tbody></table>

<h2 class="section-title">5. Security Observations</h2>
<table class="data-table"><thead><tr><th>Observation</th><th>Severity</th><th>Explanation</th><th>Recommendation</th><th>Source</th></tr></thead><tbody>${OBSERVATION_ROWS}</tbody></table>

<h2 class="section-title">6. Remediation Roadmap</h2>
<div class="summary-grid">
<div class="box"><div class="box-title">Immediate Actions — 0–7 Days</div><div class="box-body roadmap"><ul>${IMMEDIATE_HTML}</ul></div></div>
<div class="box"><div class="box-title">Short-Term Goals — 30 Days</div><div class="box-body roadmap"><ul>${SHORT_HTML}</ul></div></div>
<div class="box"><div class="box-title">Long-Term Strategy — 90 Days</div><div class="box-body roadmap"><ul>${LONG_HTML}</ul></div></div>
</div>

<h2 class="section-title">7. Conclusion</h2>
<div class="box"><div class="box-body"><p>${E_CONCLUSION}</p></div></div>

<h2 class="section-title">8. Assessment Limitations</h2>
<div class="box"><div class="box-body"><ul>${LIMITATIONS_HTML}</ul></div></div>

<h2 class="section-title">9. Technical Scanner Results</h2>
<h3 style="color:#285979">Nuclei Vulnerability Matches</h3>
<table class="data-table"><thead><tr><th>Template ID</th><th>Severity</th><th>Protocol</th><th>Status</th><th>Matched Endpoint</th></tr></thead><tbody>${NUCLEI_TABLE_ROWS}</tbody></table>

<h2 class="section-title">10. Technical Appendix</h2>
<div class="appendix">
<details><summary>Appendix A — Nmap Service Discovery Log</summary><pre>$(html_escape "$(clean_output "$NMAP_OUT")")</pre></details>
<details><summary>Appendix B — Nikto Web Assessment Log</summary><pre>$(html_escape "$(clean_output "$NIKTO_OUT")")</pre></details>
<details><summary>Appendix C — Nuclei Vulnerability Output Log</summary><pre>$(html_escape "$(clean_output "$NUCLEI_OUT")")</pre></details>
<details><summary>Appendix D — Searchsploit Exploit-DB Correlation Log</summary><pre>$(html_escape "$(clean_output "$SEARCHSPLOIT_OUT")")</pre></details>
</div>

<footer class="footer">CyberBrief — Automated Security Assessment Report. Scanner output is preserved as technical evidence; AI-generated narrative is an interpretation of the supplied evidence and should be validated by a security professional before high-impact remediation decisions.</footer>
</main></body></html>
EOF_HTML

echo -e "${GREEN}[+] Assessment completed successfully!${NC}"
echo -e "${GREEN}[+] Report generated:${NC} ${HTML_REPORT_FILE}"
