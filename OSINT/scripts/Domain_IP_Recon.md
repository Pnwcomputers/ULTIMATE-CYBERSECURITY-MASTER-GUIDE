# 💻 Domain / IP Recon Investigation Script

**Section index:** [OSINT (Open Source Intelligence) Resources](../README.md)

## 🎯 Purpose

Combines theHarvester and provider lookups with optional, explicitly enabled active scanning (direct probes require `--active`). Distinct from [Email_OSINT.md](Email_OSINT.md) (email-only, no active scanning) and [Phone_OSINT.md](Phone_OSINT.md) (phone-only) - this is the domain/IP/infrastructure half of the toolkit referenced in [../Playbook/investigation_guide.md](../Playbook/investigation_guide.md).

Script for domain and IP OSINT. The maintained [`../Playbook/scripts/scammer_audit.sh`](../Playbook/scripts/scammer_audit.sh) is **passive by default**: it queries third-party providers only. Active probes (RustScan, Nmap including `--script vuln`, banner grabs, WhatWeb, Nuclei, Dirsearch) run only with `-a`/`--active`, and only against the `-d` domain and the IPs supplied with `-i` or `-f`. IPs discovered by theHarvester get passive lookups only and are never scanned. Use `--active` only when written scope covers every target.

## ⚙️ Function

A single Bash script accepting a domain, email, or explicitly supplied IPs. It performs provider lookups and writes organized output. Only the `-d` domain and IPs supplied with `-i` or `-f` are eligible for active scans, and only when `--active` is set.

## 🏆 Goal

Collect organized OSINT findings. Passive lookups need no target authorization; add `--active` only when a written scope authorizes direct testing of every target it will probe.

## 📋 When To Use

- Investigating a scam/phishing domain or its hosting infrastructure as part of the fraud investigation workflow
- Active testing is optional and can affect third-party/shared infrastructure. Use `--active` only when written scope specifically authorizes the domain and every IP supplied with `-i`/`-f`. A domain lookup or discovered address is not authorization to probe it.

## 📑 Table Of Contents

- [Setup & Script](#-setup--script)
- [Passive-First Workflow](#-passive-first-workflow)
- [See Also](#-see-also)

## 💻 Setup & Script

**Required:** Bash, `curl`, and `jq`. `theHarvester` is optional for provider-based discovery. **Active-scan tools:** `nmap`, `whatweb`, `nuclei`, and `dirsearch`; RustScan additionally needs Docker and its pinned image.  
**Install:** `sudo apt install jq curl`; install optional tools only for the lookups and expressly authorized active scans you plan to use.  
**Usage:** The block below is an archived, non-runnable excerpt kept for reference. Use the maintained script at [`../Playbook/scripts/scammer_audit.sh`](../Playbook/scripts/scammer_audit.sh) after reviewing it; it is passive unless you add `-a`/`--active`.

**Optional API keys** (set via environment or a private `~/.config/osint-investigator/api_keys.conf`, mode `600`). The config accepts simple `export KEY="value"` entries and is parsed as data, not executed.
- `CRIMINALIP_KEY` - [criminalip.io](https://www.criminalip.io/)
- `HIBP_KEY` - [haveibeenpwned.com/API/Key](https://haveibeenpwned.com/API/Key)
- `LEAKLOOKUP_KEY` - [leak-lookup.com](https://leak-lookup.com/)
- `NETLAS_KEY` - [netlas.io](https://netlas.io/)
- `PROJECTDISCOVERY_KEY` - [projectdiscovery.io](https://projectdiscovery.io/) (for Nuclei cloud)

> **Archived script excerpt.** The block below records an older template with known Bash syntax errors. Use it for historical reference. The linked guide explains the current investigation and evidence process.

```text
#!/bin/bash

#############################################
#  SCAMMER OSINT INVESTIGATION SCRIPT v3.1
#  Template Version
#  
#  Usage: ./scammer_audit.sh -d <domain>
#         ./scammer_audit.sh -i <ip1,ip2,ip3>
#         ./scammer_audit.sh -d <domain> -i <ip1,ip2>
#         ./scammer_audit.sh -f <file_with_ips>
#         ./scammer_audit.sh -e <email>
#
#  Required dependencies: curl, jq
#  Optional provider lookup: theHarvester
#  Active-scan tools: install only when explicitly authorized to use --active
#    nmap, whatweb, nuclei, dirsearch; RustScan additionally needs Docker
#############################################

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
NC='\033[0m' # No Color

#############################################
# BRANDING CONFIGURATION
#############################################
ORG_NAME="OSINT Investigation Services"
ORG_TAG="INVESTIGATOR"

#############################################
# API KEYS (APIs NOT used by theHarvester)
#############################################
CONFIG_DIR="${HOME}/.config/osint-investigator"
API_CONFIG="${CONFIG_DIR}/api_keys.conf"

# API keys are loaded from the config file or environment.
CRIMINALIP_KEY="${CRIMINALIP_KEY:-${CRIMINALIP_API_KEY:-}}"
HIBP_KEY="${HIBP_KEY:-${HAVEIBEENPWNED_API_KEY:-}}"
LEAKLOOKUP_KEY="${LEAKLOOKUP_KEY:-${LEAKLOOKUP_API_KEY:-}}"
NETLAS_KEY="${NETLAS_KEY:-${NETLAS_API_KEY:-}}"
PROJECTDISCOVERY_KEY="${PROJECTDISCOVERY_KEY:-${PDCP_API_KEY:-}}"

load_api_keys() {
    if [ -f "$API_CONFIG" ]; then
        # Parse simple KEY=value entries; never execute the config file as shell code.
        while IFS= read -r entry || [ -n "$entry" ]; do
            [[ "$entry" =~ ^[[:space:]]*(#|$) ]] && continue
            if [[ "$entry" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
                key="${BASH_REMATCH[2]}"
                value="${BASH_REMATCH[3]}"
                value="${value%\"}"; value="${value#\"}"
                value="${value%\'}"; value="${value#\'}"
                case "$key" in
                    CRIMINALIP_KEY|CRIMINALIP_API_KEY|criminalip_api_key) [ -n "$CRIMINALIP_KEY" ] || CRIMINALIP_KEY="$value" ;;
                    HAVEIBEENPWNED_API_KEY|HIBP_KEY|hibp_key|haveibeenpwned_api_key) [ -n "$HIBP_KEY" ] || HIBP_KEY="$value" ;;
                    LEAKLOOKUP_KEY|LEAKLOOKUP_API_KEY|leaklookup_api_key) [ -n "$LEAKLOOKUP_KEY" ] || LEAKLOOKUP_KEY="$value" ;;
                    NETLAS_KEY|NETLAS_API_KEY|netlas_api_key) [ -n "$NETLAS_KEY" ] || NETLAS_KEY="$value" ;;
                    PROJECTDISCOVERY_KEY|PDCP_API_KEY|pdcp_api_key) [ -n "$PROJECTDISCOVERY_KEY" ] || PROJECTDISCOVERY_KEY="$value" ;;
                esac
            fi
        done < "$API_CONFIG"
    else
        echo -e "${YELLOW}[!] API config not found at $API_CONFIG. Set keys via environment variables.${NC}" >&2
    fi
}

#############################################
# Variables
#############################################
DOMAIN=""
IPS=()
IP_FILE=""
EMAIL=""
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
SKIP_AGGRESSIVE=false
ACTIVE_SCAN=false
EXPLICIT_IPS=()
SKIP_NUCLEI=false
SKIP_DIRSEARCH=false
QUICK_MODE=false
PARALLEL_MODE=false
MAX_PARALLEL=3

# Banner
print_banner() {
    echo -e "${CYAN}"
    echo "╔════════════════════════════════════════════════════════════════════╗"
    echo "║           SCAMMER OSINT INVESTIGATION SCRIPT v3.1                  ║"
    echo "║                [ORGANIZATION/TOOL NAME HERE]                       ║"
    echo "╠════════════════════════════════════════════════════════════════════╣"
    echo "║  theHarvester: Shodan, VirusTotal, Hunter, SecurityTrails,         ║"
    echo "║                 WhoisXML, ZoomEye, Censys, FullHunt, IntelX        ║"
    echo "╠════════════════════════════════════════════════════════════════════╣"
    echo "║  Additional:    CriminalIP, HIBP, LeakLookup, Netlas, Nmap,        ║"
    echo "║                 Nuclei, Dirsearch, WhatWeb, RustScan               ║"
    echo "╚════════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# Usage
usage() {
    echo "Usage: $0 -d <domain> [-i <ip1,ip2,ip3>] [options]"
    echo "       $0 -i <ip1,ip2,ip3> [options]"
    echo "       $0 -e <email> [options]"
    echo "       $0 -f <file_with_ips> [options]"
    echo ""
    echo "Options:"
    echo "  -d    Target domain"
    echo "  -i    Target IP address(es), comma-separated"
    echo "  -e    Target email address for breach lookups"
    echo "  -f    File containing IPs (one per line)"
    echo "  --active  Enable direct scans for explicitly supplied individual IPs only (requires authorization)"
    echo "        CIDR ranges, hostnames, and discovered IPs are not scanned"
    echo "  -s    Skip the full-port Nmap scan"
    echo "  -n    Skip Nuclei vulnerability scan"
    echo "  -D    Skip Dirsearch directory enumeration"
    echo "  -q    Quick mode (skip slow scans)"
    echo "  -p    Parallel mode (scan multiple IPs simultaneously)"
    echo "  -h    Show this help message"
    echo ""
    exit 1
}

# Check dependencies
check_dependencies() {
    echo -e "${BLUE}[*] Checking dependencies...${NC}"
    
    MISSING=()
    command -v curl &> /dev/null || MISSING+=("curl")
    command -v jq &> /dev/null || MISSING+=("jq")
    if [ "$ACTIVE_SCAN" = true ]; then
        command -v nmap &> /dev/null || MISSING+=("nmap (required for --active)")
    fi
    
    OPTIONAL_MISSING=()
    command -v theHarvester &> /dev/null || OPTIONAL_MISSING+=("theHarvester")
    command -v whatweb &> /dev/null || OPTIONAL_MISSING+=("whatweb")
    command -v nuclei &> /dev/null || OPTIONAL_MISSING+=("nuclei")
    command -v dirsearch &> /dev/null || OPTIONAL_MISSING+=("dirsearch")
    command -v nc &> /dev/null || OPTIONAL_MISSING+=("netcat-openbsd")
    command -v whois &> /dev/null || OPTIONAL_MISSING+=("whois")
    
    if command -v docker &> /dev/null; then
        docker image inspect rustscan/rustscan:2.1.1 &> /dev/null || OPTIONAL_MISSING+=("rustscan")
    else
        OPTIONAL_MISSING+=("docker+rustscan")
    fi
    
    if [ ${#MISSING[@]} -gt 0 ]; then
        echo -e "${RED}[!] Missing required: ${MISSING[*]}${NC}"
        echo -e "${RED}[!] Install: sudo apt install ${MISSING[*]}${NC}"
        exit 1
    fi
    
    if [ ${#OPTIONAL_MISSING[@]} -gt 0 ]; then
        echo -e "${YELLOW}[!] Missing optional: ${OPTIONAL_MISSING[*]}${NC}"
    else
        echo -e "${GREEN}[+] All dependencies found!${NC}"
    fi
    echo ""
}

# Parse the long active-scan option, then use getopts for short options.
ARGS=()
for arg in "$@"; do
    if [ "$arg" = "--active" ]; then ACTIVE_SCAN=true; else ARGS+=("$arg"); fi
done
set -- "${ARGS[@]}"

# Parse arguments
while getopts "d:i:e:f:snDqph" opt; do
    case $opt in
        d) DOMAIN="$OPTARG" ;;
        i) IFS=',' read -ra parsed_ips <<< "$OPTARG"; IPS+=("${parsed_ips[@]}") ;;
        e) EMAIL="$OPTARG" ;;
        f) IP_FILE="$OPTARG" ;;
        s) SKIP_AGGRESSIVE=true ;;
        n) SKIP_NUCLEI=true ;;
        D) SKIP_DIRSEARCH=true ;;
        q) QUICK_MODE=true; SKIP_NUCLEI=true; SKIP_DIRSEARCH=true ;;
        p) PARALLEL_MODE=true ;;
        h) usage ;;
        *) usage ;;
    esac
done

# Load IPs from file
if [ -n "$IP_FILE" ]; then
    if [ -f "$IP_FILE" ]; then
        while IFS= read -r line; do
            [[ -z "$line" || "$line" =~ ^# ]] && continue
            IPS+=("$line")
        done < "$IP_FILE"
    else
        echo -e "${RED}[!] Error: File $IP_FILE not found${NC}"
        exit 1
    fi
fi

EXPLICIT_IPS=("${IPS[@]}")

# Validate input
if [ -z "$DOMAIN" ] && [ ${#IPS[@]} -eq 0 ] && [ -z "$EMAIL" ]; then
    echo -e "${RED}[!] Error: Provide domain (-d), IP(s) (-i), email (-e), or file (-f)${NC}"
    usage
fi

# Create output directory
if [ -n "$DOMAIN" ]; then
    OUTPUT_DIR="scammer_audit_${DOMAIN}_${TIMESTAMP}"
elif [ -n "$EMAIL" ]; then
    EMAIL_SAFE=$(echo "$EMAIL" | tr '@.' '_')
    OUTPUT_DIR="scammer_audit_${EMAIL_SAFE}_${TIMESTAMP}"
else
    OUTPUT_DIR="scammer_audit_${IPS[0]}_${TIMESTAMP}"
fi
mkdir -p "$OUTPUT_DIR"/{ips,domain,email}

LOG_FILE="$OUTPUT_DIR/audit_log.txt"

# Logging
log() {
    echo -e "$1" | tee -a "$LOG_FILE"
}

section() {
    log ""
    log "${BLUE}═══════════════════════════════════════════════════════════════${NC}"
    log "${YELLOW}  $1${NC}"
    log "${BLUE}═══════════════════════════════════════════════════════════════${NC}"
    log ""
}

ip_section() {
    log ""
    log "${CYAN}───────────────────────────────────────────────────────────────${NC}"
    log "${GREEN}  IP: $1${NC}"
    log "${CYAN}───────────────────────────────────────────────────────────────${NC}"
}

pretty_json() {
    jq '.' 2>/dev/null || cat
}

# Pass API credentials through curl's stdin config, not its process arguments.
# Provider systems may still retain URL or request logs.
private_curl_status_headers() {
    local URL="$1" OUTPUT="$2" HEADER
    shift 2
    [[ "$URL" =~ ^https://[A-Za-z0-9._~:/?=%&+-]+$ ]] || return 2
    {
        printf 'url = "%s"\n' "$URL"
        for HEADER in "$@"; do
            [[ "$HEADER" =~ ^[A-Za-z0-9-]+:[[:space:]][A-Za-z0-9._+-]+$ ]] || return 2
            printf 'header = "%s"\n' "$HEADER"
        done
    } | curl --config - --silent --show-error --max-time 20 \
        --output "$OUTPUT" --write-out "%{http_code}"
}

private_curl_status_form() {
    local URL="$1" OUTPUT="$2" FORM_DATA="$3"
    [[ "$URL" =~ ^https://[A-Za-z0-9._~:/?=%&+-]+$ ]] || return 2
    [[ "$FORM_DATA" =~ ^[A-Za-z0-9._@%+=&-]+$ ]] || return 2
    {
        printf 'url = "%s"\n' "$URL"
        printf 'data = "%s"\n' "$FORM_DATA"
    } | curl --config - --silent --show-error --max-time 20 \
        --output "$OUTPUT" --write-out "%{http_code}"
}

# Start
print_banner
check_dependencies
load_api_keys

log "Investigation started: $(date)"
log "Output directory: $OUTPUT_DIR"
[ -n "$DOMAIN" ] && log "Target Domain: $DOMAIN"
[ -n "$EMAIL" ] && log "Target Email: $EMAIL"
log "Target IPs: ${IPS[*]:-Will extract from theHarvester}"
log "Quick Mode: $QUICK_MODE | Parallel Mode: $PARALLEL_MODE | Active scans: $ACTIVE_SCAN"
log ""

#############################################
# API FUNCTIONS (Not covered by theHarvester)
#############################################

query_criminalip() {
    local IP="$1"
    local OUTPUT="$2"
    log "${GREEN}    [*] Querying CriminalIP...${NC}"
    if [[ ! "$CRIMINALIP_KEY" =~ ^[A-Za-z0-9._-]+$ ]]; then
        log "${YELLOW}[!] CriminalIP key missing or malformed; lookup skipped.${NC}"
        return
    fi
    local HTTP_CODE
    HTTP_CODE=$(private_curl_status_headers "https://api.criminalip.io/v1/ip/data?ip=$IP" "$OUTPUT" "x-api-key: $CRIMINALIP_KEY")
    [ "$HTTP_CODE" = "200" ] || log "${YELLOW}[!] CriminalIP lookup unverified (HTTP ${HTTP_CODE:-000}).${NC}"
    
    if command -v jq &> /dev/null && [ -s "$OUTPUT" ]; then
        SCORE=$(jq -r '.score // empty' "$OUTPUT" 2>/dev/null)
        if [ -n "$SCORE" ] && [ "$SCORE" != "null" ]; then
            log "${YELLOW}    [!] CriminalIP Score: $SCORE${NC}"
        fi
    fi
}

query_hibp() {
    local EMAIL="$1"
    local OUTPUT="$2"
    log "${GREEN}[*] Checking HaveIBeenPwned for breaches...${NC}"
    local EMAIL_ENCODED HTTP_CODE
    EMAIL_ENCODED=$(jq -rn --arg value "$EMAIL" '$value|@uri')
    HTTP_CODE=$(private_curl_status_headers "https://haveibeenpwned.com/api/v3/breachedaccount/$EMAIL_ENCODED?truncateResponse=false" "$OUTPUT" "hibp-api-key: $HIBP_KEY" "user-agent: ${ORG_TAG}-Framework")
    
    if [ "$HTTP_CODE" = "200" ] && [ -s "$OUTPUT" ]; then
        BREACH_COUNT=$(jq '. | length' "$OUTPUT" 2>/dev/null || echo "0")
        if [ "$BREACH_COUNT" -gt 0 ] 2>/dev/null; then
            log "${RED}    [!] BREACHED! Found in $BREACH_COUNT breach(es)!${NC}"
            jq -r '.[].Name' "$OUTPUT" 2>/dev/null | while read breach; do
                log "${RED}        - $breach${NC}"
            done
        fi
    elif [ "$HTTP_CODE" = "404" ]; then
        echo '{"status":"clean","breaches":[]}' > "$OUTPUT"
        log "${GREEN}    [+] No breaches found${NC}"
    else
        log "${YELLOW}    [!] HIBP lookup unverified (HTTP ${HTTP_CODE:-000}); see ${OUTPUT}.${NC}"
    fi
}

query_hibp_pastes() {
    local EMAIL="$1"
    local OUTPUT="$2"
    log "${GREEN}[*] Checking HaveIBeenPwned for pastes...${NC}"
    local EMAIL_ENCODED HTTP_CODE
    EMAIL_ENCODED=$(jq -rn --arg value "$EMAIL" '$value|@uri')
    HTTP_CODE=$(private_curl_status_headers "https://haveibeenpwned.com/api/v3/pasteaccount/$EMAIL_ENCODED" "$OUTPUT" "hibp-api-key: $HIBP_KEY" "user-agent: ${ORG_TAG}-Framework")
    if [ "$HTTP_CODE" = "404" ]; then echo '{"status":"clean","pastes":[]}' > "$OUTPUT"; fi
    [ "$HTTP_CODE" = "200" ] || [ "$HTTP_CODE" = "404" ] || log "${YELLOW}[!] HIBP paste lookup unverified (HTTP ${HTTP_CODE:-000}).${NC}"
}

query_leaklookup() {
    local QUERY="$1"
    local TYPE="$2"
    local OUTPUT="$3"
    log "${GREEN}[*] Querying LeakLookup ($TYPE)...${NC}"
    if [[ ! "$LEAKLOOKUP_KEY" =~ ^[A-Za-z0-9._-]+$ ]]; then
        log "${YELLOW}[!] LeakLookup key missing or malformed; lookup skipped.${NC}"
        return
    fi
    local QUERY_ENCODED HTTP_CODE
    QUERY_ENCODED=$(jq -rn --arg value "$QUERY" '$value|@uri')
    HTTP_CODE=$(private_curl_status_form "https://leak-lookup.com/api/search" "$OUTPUT" "key=$LEAKLOOKUP_KEY&type=$TYPE&query=$QUERY_ENCODED")
    [ "$HTTP_CODE" = "200" ] || log "${YELLOW}[!] LeakLookup lookup unverified (HTTP ${HTTP_CODE:-000}).${NC}"
}

query_netlas() {
    local IP="$1"
    local OUTPUT="$2"
    log "${GREEN}    [*] Querying Netlas...${NC}"
    if [[ ! "$NETLAS_KEY" =~ ^[A-Za-z0-9._-]+$ ]]; then
        log "${YELLOW}[!] Netlas key missing or malformed; lookup skipped.${NC}"
        return
    fi
    local HTTP_CODE
    HTTP_CODE=$(private_curl_status_headers "https://app.netlas.io/api/host/$IP/" "$OUTPUT" "Authorization: Bearer $NETLAS_KEY")
    [ "$HTTP_CODE" = "200" ] || log "${YELLOW}[!] Netlas lookup unverified (HTTP ${HTTP_CODE:-000}).${NC}"
}

query_ipinfo() {
    local IP="$1"
    local OUTPUT="$2"
    log "${GREEN}    [*] Querying ipinfo.io...${NC}"
    curl -s "https://ipinfo.io/$IP" | pretty_json > "$OUTPUT" 2>&1
}

query_rdap() {
    local IP="$1"
    local OUTPUT="$2"
    log "${GREEN}    [*] Querying HTTPS RDAP network registration (not geolocation)...${NC}"
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --max-redirs 5 --max-time 30 "https://rdap.org/ip/$IP" \
        | pretty_json > "$OUTPUT" 2>&1
}

#############################################
# Nuclei Scan
#############################################
run_nuclei() {
    local TARGET="$1"
    local OUTPUT_FILE="$2"
    
    if [ "$SKIP_NUCLEI" = true ]; then
        log "${YELLOW}[!] Nuclei skipped${NC}"
        return
    fi
    
    if command -v nuclei &> /dev/null; then
        log "${GREEN}[*] Running Nuclei vulnerability scan...${NC}"
        nuclei -update-templates -silent 2>/dev/null
        nuclei -u "$TARGET" -severity low,medium,high,critical -silent -o "$OUTPUT_FILE" 2>&1
    fi
}

#############################################
# Dirsearch
#############################################
run_dirsearch() {
    local TARGET="$1"
    local OUTPUT_FILE="$2"
    
    if [ "$SKIP_DIRSEARCH" = true ]; then
        log "${YELLOW}[!] Dirsearch skipped${NC}"
        return
    fi
    
    if command -v dirsearch &> /dev/null; then
        log "${GREEN}[*] Running Dirsearch directory enumeration...${NC}"
        dirsearch -u "$TARGET" -e php,html,js,txt,asp,aspx,jsp,bak,old,zip -q --format plain -o "$OUTPUT_FILE" 2>&1
    fi
}

#############################################
# RustScan
#############################################
run_rustscan() {
    local IP="$1"
    local OUTPUT="$2"
    
    if command -v docker &> /dev/null && docker image inspect rustscan/rustscan:2.1.1 &> /dev/null; then
        log "${GREEN}[*] Running RustScan (fast port discovery)...${NC}"
        timeout 120 docker run --rm rustscan/rustscan:2.1.1 -a "$IP" --ulimit 5000 -b 1500 -- -sV 2>&1 | tee "$OUTPUT"
        return 0
    else
        return 1
    fi
}

#############################################
# SCAN SINGLE IP
#############################################
process_ip() {
    local IP="$1"
    local IP_SAFE=$(echo "$IP" | tr ':' '_')
    local IP_DIR="$OUTPUT_DIR/ips/$IP_SAFE"
    mkdir -p "$IP_DIR"
    
    ip_section "$IP"
    
    query_ipinfo "$IP" "$IP_DIR/ipinfo.json"
    query_rdap "$IP" "$IP_DIR/rdap.json"
    
    if [[ ! "$IP" =~ ":" ]] && command -v whois &> /dev/null; then
        whois -h whois.arin.net "$IP" > "$IP_DIR/whois_arin.txt" 2>&1
    fi
    
    query_criminalip "$IP" "$IP_DIR/criminalip.json"
    query_netlas "$IP" "$IP_DIR/netlas.json"
    query_leaklookup "$IP" "ip_address" "$IP_DIR/leaklookup.json"
    
    if [ "$ACTIVE_SCAN" != true ]; then
        log "${GREEN}[+] Passive provider lookups for $IP complete; direct scans were not run.${NC}"
        return
    fi
    
    run_rustscan "$IP" "$IP_DIR/rustscan.txt"
    
    log "${GREEN}[*] Running Nmap scans...${NC}"
    nmap -sV -sC "$IP" -oN "$IP_DIR/nmap_basic.txt" -oX "$IP_DIR/nmap_basic.xml" > /dev/null 2>&1
    
    if [ "$QUICK_MODE" = false ] && [ "$SKIP_AGGRESSIVE" = false ]; then
        nmap -p- -T3 "$IP" -oN "$IP_DIR/nmap_fullport.txt" > /dev/null 2>&1
    fi
    
    nmap --script dns-nsid "$IP" -oN "$IP_DIR/nmap_dns.txt" > /dev/null 2>&1
    nmap --script vuln "$IP" -oN "$IP_DIR/nmap_vuln.txt" > /dev/null 2>&1
    
    # Banner Grab
    if command -v nc &> /dev/null; then
        printf '' | timeout 5 nc -v "$IP" 80 > "$IP_DIR/banner_80.txt" 2>&1
    fi
    
    # Web Recon
    PORT80_OPEN=$(grep -c "80/tcp.*open" "$IP_DIR/nmap_basic.txt" 2>/dev/null || echo 0)
    if [ "$PORT80_OPEN" -gt 0 ]; then
        WEB_TARGET="http://$IP"
        command -v whatweb &>/dev/null && whatweb "$WEB_TARGET" --log-json="$IP_DIR/whatweb.json" > "$IP_DIR/whatweb.txt" 2>&1
        run_nuclei "$WEB_TARGET" "$IP_DIR/nuclei_results.txt"
        run_dirsearch "$WEB_TARGET" "$IP_DIR/dirsearch_results.txt"
    fi
    
    log "${GREEN}[+] IP $IP scan complete${NC}"
}

#############################################
# 1) theHarvester - Domain OSINT
#############################################
if [ -n "$DOMAIN" ]; then
    section "1) theHarvester - Domain Reconnaissance"
    if command -v theHarvester &> /dev/null; then
        theHarvester -d "$DOMAIN" -b hunter,shodan,virustotal,whoisxml,zoomeye,censys,fullhunt,intelx,securityTrails 2>&1 | tee "$OUTPUT_DIR/1_theharvester.txt"
        
        # Discovered addresses are recorded as intelligence only, never scanned automatically.
        IPV4_LIST=$(grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$OUTPUT_DIR/1_theharvester.txt" | sort -u)
        printf '%s\n' "$IPV4_LIST" > "$OUTPUT_DIR/discovered_ips.txt"
    fi
fi

#############################################
# 2) Additional Domain Intelligence (provider lookup only)
#############################################
if [ -n "$DOMAIN" ]; then
    section "2) Additional Domain Intelligence"
    query_leaklookup "$DOMAIN" "domain" "$OUTPUT_DIR/domain/leaklookup.json"
    if [ "$ACTIVE_SCAN" = true ]; then
        log "${YELLOW}[!] Direct domain probes are disabled; supply explicitly authorized individual IPs with -i/-f to scan.${NC}"
    fi
fi

#############################################
# 3) Email Investigation
#############################################
if [ -n "$EMAIL" ]; then
    section "3) Email Investigation"
    query_hibp "$EMAIL" "$OUTPUT_DIR/email/hibp_breaches.json"
    sleep 2
    query_hibp_pastes "$EMAIL" "$OUTPUT_DIR/email/hibp_pastes.json"
    query_leaklookup "$EMAIL" "email_address" "$OUTPUT_DIR/email/leaklookup.json"
fi

#############################################
# 4) Provider lookups and optional active scans of explicitly supplied IPs
#############################################
if [ ${#EXPLICIT_IPS[@]} -gt 0 ]; then
    for IP in "${EXPLICIT_IPS[@]}"; do
        if [[ ! "$IP" =~ ^[0-9A-Fa-f:.]+$ ]]; then
            log "${RED}[!] Rejected non-literal or ranged target '$IP'; provide individual IPv4/IPv6 addresses only.${NC}"
            exit 2
        fi
    done
    if [ "$ACTIVE_SCAN" = true ]; then
        section "4) Provider lookups and active scans of ${#EXPLICIT_IPS[@]} explicitly supplied IP address(es)"
        log "${YELLOW}[!] Confirm these exact IPs are in your written testing scope before continuing.${NC}"
    else
        section "4) Passive provider lookups for ${#EXPLICIT_IPS[@]} explicitly supplied IP address(es)"
    fi
    if [ "$PARALLEL_MODE" = true ]; then
        job_count=0
        for IP in "${EXPLICIT_IPS[@]}"; do
            process_ip "$IP" &
            job_count=$((job_count + 1))
            if [ $job_count -ge $MAX_PARALLEL ]; then
                wait -n 2>/dev/null || wait
                job_count=$((job_count - 1))
            fi
        done
        wait
    else
        for IP in "${EXPLICIT_IPS[@]}"; do
            process_ip "$IP"
        done
    fi
elif [ "$ACTIVE_SCAN" = true ]; then
    log "${YELLOW}[!] --active was set, but no explicit IPs were supplied; no direct scans were run.${NC}"
else
    log "${GREEN}[+] Passive-only domain/email mode: discovered IPs are recorded, not probed.${NC}"
fi

#############################################
# 6) Generate Master Summary
#############################################
section "6) Generating Master Summary Report"
SUMMARY_FILE="$OUTPUT_DIR/MASTER_SUMMARY.txt"

cat << EOF > "$SUMMARY_FILE"
╔═══════════════════════════════════════════════════════════════════════════╗
║               SCAMMER INVESTIGATION MASTER REPORT v3.1                    ║
║                       [ORGANIZATION NAME]                                 ║
╚═══════════════════════════════════════════════════════════════════════════╝
Report Generated: $(date)
EOF

log "${GREEN}[+] Master summary: $SUMMARY_FILE${NC}"
section "Investigation Complete!"
```

<a id="passive-first-workflow"></a>
## 🔄 Passive-First Workflow

```mermaid
flowchart LR
    A[Domain or email] --> B[Provider lookups]
    B --> C[Discovered IPs recorded for review]
    C -. never auto-scanned .-> D[Operator validates written scope]
    E[Explicit individual IPs from -i or -f] --> F{--active enabled?}
    D --> F
    F -- No --> G[No direct probes]
    F -- Yes --> H[Nmap and optional web scans]
```

<a id="related-files"></a>
## 📎 See Also

- [../Playbook/README.md](../Playbook/README.md) - Playbook that calls this script
- [Email_OSINT.md](Email_OSINT.md) - Email investigation script
- [Phone_OSINT.md](Phone_OSINT.md) - Phone investigation script
- [../../Tradecraft/osint-threat-intel.md](../../Tradecraft/osint-threat-intel.md) - Manual OSINT techniques for deeper analysis

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
