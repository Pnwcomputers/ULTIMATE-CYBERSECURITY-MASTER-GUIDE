#!/bin/bash

# Investigation output can contain personal or case-sensitive data.
umask 077

#############################################
#  PHONE NUMBER OSINT INVESTIGATION SCRIPT v1.0
#  Pacific Northwest Computers (PNWC) ~ github.com/Pnwcomputers
#  
#  Usage: ./phone_audit.sh -p <phone_number>
#         ./phone_audit.sh -p <phone1,phone2,phone3>
#         ./phone_audit.sh -f <file_with_phones>
#
#  Phone format: Include country code (e.g., +1234567890 or 1234567890)
#
#  Dependencies:
#    sudo apt install jq curl
#############################################

# Colors for output
_PNWC_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/trusted_conf.sh"
# shellcheck source=lib/trusted_conf.sh
source "$_PNWC_LIB" || { echo "Missing helper library: $_PNWC_LIB" >&2; exit 1; }

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

#############################################
# API KEYS
#############################################
CONFIG_DIR="${HOME}/.config/osint-investigator"
API_CONFIG="${CONFIG_DIR}/api_keys.conf"

# API keys are loaded from the config file or environment. Support both the
# short variable names used by this script and the variable names supported by the private local configuration or environment.
NUMVERIFY_KEY="${NUMVERIFY_KEY:-${NUMVERIFY_API_KEY:-${NV_API_KEY:-}}}"
VERIPHONE_KEY="${VERIPHONE_KEY:-${VERIPHONE_API_KEY:-${VP_API_KEY:-}}}"
ABSTRACTAPI_KEY="${ABSTRACTAPI_KEY:-${ABP_API_KEY:-${abstractapi_key:-}}}"
INTELX_KEY="${INTELX_KEY:-${INTELX_API_KEY:-}}"
LEAKLOOKUP_KEY="${LEAKLOOKUP_KEY:-${LEAKLOOKUP_API_KEY:-}}"

# Truecaller (requires special access)
# TRUECALLER_KEY=""

load_api_keys() {
    if [ -f "$API_CONFIG" ]; then
        source_trusted "$API_CONFIG" || true

        NUMVERIFY_KEY="${NUMVERIFY_KEY:-${NUMVERIFY_API_KEY:-${NV_API_KEY:-${numverify_api_key:-}}}}"
        VERIPHONE_KEY="${VERIPHONE_KEY:-${VERIPHONE_API_KEY:-${VP_API_KEY:-${veriphone_api_key:-}}}}"
        ABSTRACTAPI_KEY="${ABSTRACTAPI_KEY:-${ABP_API_KEY:-${abstractapi_key:-}}}"
        INTELX_KEY="${INTELX_KEY:-${INTELX_API_KEY:-${intelx_api_key:-}}}"
        LEAKLOOKUP_KEY="${LEAKLOOKUP_KEY:-${LEAKLOOKUP_API_KEY:-${leaklookup_api_key:-}}}"
    else
        echo -e "${YELLOW}[!] API config not found at $API_CONFIG. Set keys via environment variables.${NC}" >&2
    fi
}

#############################################
# Variables
#############################################
PHONES=()
PHONE_FILE=""
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
QUICK_MODE=false
PARALLEL_MODE=false
MAX_PARALLEL=3

# Banner
print_banner() {
    echo -e "${CYAN}"
    echo "╔════════════════════════════════════════════════════════════════════╗"
    echo "║          PHONE NUMBER OSINT INVESTIGATION SCRIPT v1.0              ║"
    echo "║                 Pacific Northwest Computers                        ║"
    echo "╠════════════════════════════════════════════════════════════════════╣"
    echo "║  APIs: NumVerify | Veriphone | IntelX | LeakLookup                 ║"
    echo "║        Carrier Lookup | Phone Format Validation                    ║"
    echo "╚════════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# Usage
usage() {
    echo "Usage: $0 -p <phone_number> [options]"
    echo "       $0 -p <phone1,phone2,phone3> [options]"
    echo "       $0 -f <file_with_phones> [options]"
    echo ""
    echo "Options:"
    echo "  -p    Target phone number(s), comma-separated"
    echo "        Format: Include country code (e.g., +12025550123 or 12025550123)"
    echo "  -f    File containing phone numbers (one per line)"
    echo "  -q    Quick mode (skip slow lookups)"
    echo "  -P    Parallel mode (investigate multiple numbers simultaneously)"
    echo "  -h    Show this help message"
    echo ""
    echo "Examples:"
    echo "  $0 -p +12025550123"
    echo "  $0 -p 12025550123,12025550199"
    echo "  $0 -f phone_list.txt"
    echo "  $0 -p +12025550123 -q"
    exit 1
}

# Check dependencies
check_dependencies() {
    echo -e "${BLUE}[*] Checking dependencies...${NC}"
    
    MISSING=()
    command -v curl &> /dev/null || MISSING+=("curl")
    command -v jq &> /dev/null || MISSING+=("jq")
    
    if [ ${#MISSING[@]} -gt 0 ]; then
        echo -e "${RED}[!] Missing required: ${MISSING[*]}${NC}"
        echo -e "${RED}[!] Install: sudo apt install ${MISSING[*]}${NC}"
        exit 1
    fi
    
    echo -e "${GREEN}[+] All dependencies found!${NC}"
    echo ""
}

# Normalize phone number (remove special chars, ensure format)
normalize_phone() {
    local PHONE="$1"
    # Remove +, -, (, ), spaces — use sed to avoid GNU tr hex-escape parsing quirks
    echo "$PHONE" | sed 's/[+() .-]//g' | sed 's/^00//'
}

# Extract country code (basic - assumes US +1 if 10 digits)
get_country_code() {
    local PHONE="$1"
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    local LEN=${#NORMALIZED}
    
    if [ "$LEN" -eq 10 ]; then
        echo "1"  # Assume US
    elif [ "$LEN" -eq 11 ] && [[ "$NORMALIZED" == 1* ]]; then
        echo "1"  # US with country code
    elif [ "$LEN" -gt 10 ]; then
        # Try to extract country code (first 1-3 digits)
        echo "${NORMALIZED:0:$((LEN-10))}"
    else
        echo "unknown"
    fi
}

# Get national number (without country code)
get_national_number() {
    local PHONE="$1"
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    local LEN=${#NORMALIZED}
    
    if [ "$LEN" -eq 10 ]; then
        echo "$NORMALIZED"
    elif [ "$LEN" -eq 11 ] && [[ "$NORMALIZED" == 1* ]]; then
        echo "${NORMALIZED:1}"
    elif [ "$LEN" -gt 10 ]; then
        echo "${NORMALIZED: -10}"
    else
        echo "$NORMALIZED"
    fi
}

# Format phone for display
format_phone() {
    local PHONE="$1"
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    local NATIONAL; NATIONAL=$(get_national_number "$PHONE")
    local COUNTRY; COUNTRY=$(get_country_code "$PHONE")
    
    if [ ${#NATIONAL} -eq 10 ]; then
        echo "+$COUNTRY (${NATIONAL:0:3}) ${NATIONAL:3:3}-${NATIONAL:6:4}"
    else
        echo "+$COUNTRY $NATIONAL"
    fi
}

# Parse arguments
while getopts "p:f:qPh" opt; do
    case $opt in
        p) IFS=',' read -ra PHONES <<< "$OPTARG" ;;
        f) PHONE_FILE="$OPTARG" ;;
        q) QUICK_MODE=true ;;
        P) PARALLEL_MODE=true ;;
        h) usage ;;
        *) usage ;;
    esac
done

# Load phones from file
if [ -n "$PHONE_FILE" ]; then
    if [ -f "$PHONE_FILE" ]; then
        while IFS= read -r line; do
            [[ -z "$line" || "$line" =~ ^# ]] && continue
            PHONES+=("$line")
        done < "$PHONE_FILE"
    else
        echo -e "${RED}[!] Error: File $PHONE_FILE not found${NC}"
        exit 1
    fi
fi

# Validate input
if [ ${#PHONES[@]} -eq 0 ]; then
    echo -e "${RED}[!] Error: Provide phone number(s) (-p) or file (-f)${NC}"
    usage
fi

# Create output directory
PHONE_SAFE=$(normalize_phone "${PHONES[0]}")
OUTPUT_DIR="phone_audit_${PHONE_SAFE}_${TIMESTAMP}"
mkdir -p "$OUTPUT_DIR"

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

phone_section() {
    log ""
    log "${CYAN}───────────────────────────────────────────────────────────────${NC}"
    log "${GREEN}  Phone: $1${NC}"
    log "${CYAN}───────────────────────────────────────────────────────────────${NC}"
}

pretty_json() {
    jq '.' 2>/dev/null || cat
}

# query_api OUTPUT LABEL URL [CURL_ARGS...] — fetch JSON evidence with curl. URLs,
# including query-string API credentials, are passed through curl's stdin config so
# they do not appear in its process arguments. Providers may still retain URL logs.
private_intelx_search() {
    local term="$1" target="$2" payload
    [[ "$INTELX_KEY" =~ ^[A-Za-z0-9._-]+$ && "$target" =~ ^[12]$ ]] || return 2
    payload=$(jq -cn --arg term "$term" --argjson target "$target" \
        '{term:$term,maxresults:100,media:0,target:$target}') || return 2
    local intelx_host="${INTELX_API_HOST:-2.intelx.io}"
    # IntelX serves each account tier from its own host (help.intelx.io/api):
    # 2.intelx.io = paid, free.intelx.io = free, public.intelx.io = no account.
    case "$intelx_host" in 2.intelx.io|free.intelx.io|public.intelx.io) ;; *) return 2 ;; esac
    {
        printf 'url = "%s"\n' "https://${intelx_host}/phonebook/search"
        printf 'header = "x-key: %s"\n' "$INTELX_KEY"
    } | curl --config - --silent --show-error --fail --max-time 20 \
        --header "Content-Type: application/json" --data-binary "$payload"
}

query_api() {
    local output="$1" label="$2" url="$3" rc=0 body curl_config; shift 3
    local https_url_pattern='^https://[A-Za-z0-9._~:/?=%&+-]+$'
    if [[ ! "$url" =~ $https_url_pattern ]]; then
        printf 'Invalid HTTPS URL for %s\n' "$label" > "${output}.err"
        : > "$output"
        return 2
    fi
    curl_config="url = \"$url\""$'\n'
    while (($#)); do
        case "$1" in
            -H|--header)
                (($# >= 2)) || return 2
                [[ "$2" =~ ^[A-Za-z0-9-]+:[[:space:]][A-Za-z0-9._+-]+$ ]] || {
                    printf 'Rejected unsafe header for %s\n' "$label" > "${output}.err"
                    : > "$output"
                    return 2
                }
                curl_config+="header = \"$2\""$'\n'
                shift 2
                ;;
            -d|--data)
                (($# >= 2)) || return 2
                local form_pattern='^[A-Za-z0-9._@%+=&-]+$'
                [[ "$2" =~ $form_pattern ]] || {
                    printf 'Rejected unsafe form data for %s\n' "$label" > "${output}.err"
                    : > "$output"
                    return 2
                }
                curl_config+="data = \"$2\""$'\n'
                shift 2
                ;;
            *)
                printf 'Rejected unsupported curl option for %s\n' "$label" > "${output}.err"
                : > "$output"
                return 2
                ;;
        esac
    done
    body="$(printf '%s' "$curl_config" | curl --config - -sS --fail --max-time 20 2>"${output}.err")" || rc=$?
    : > "$output"
    if (( rc != 0 )) || [ -z "$body" ]; then
        log "${YELLOW}    [!] ${label} lookup FAILED (curl exit ${rc}$( [ -z "$body" ] && echo ", empty response" )) — UNVERIFIED, see ${output}.err${NC}"
        return 1
    fi
    printf '%s' "$body" | pretty_json > "$output"
}
# Start
print_banner
check_dependencies
load_api_keys

log "Investigation started: $(date)"
log "Output directory: $OUTPUT_DIR"
log "Target Phones: ${PHONES[*]}"
log "Quick Mode: $QUICK_MODE | Parallel Mode: $PARALLEL_MODE"
log ""


#############################################
# API FUNCTIONS
#############################################

# NumVerify - Phone validation and carrier lookup
query_numverify() {
    local PHONE="$1"
    local OUTPUT="$2"
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    
    log "${GREEN}    [*] Checking NumVerify...${NC}"
    
    if [ -z "$NUMVERIFY_KEY" ]; then
        log "${YELLOW}    [!] NumVerify API key not configured${NC}"
        echo '{"error": "API key not configured"}' > "$OUTPUT"
        return
    fi
    
    query_api "$OUTPUT" NumVerify "https://api.apilayer.com/number_verification/validate?number=$NORMALIZED" -H "apikey: $NUMVERIFY_KEY" || return

    if [ -s "$OUTPUT" ]; then
        VALID=$(jq -r '.valid // false' "$OUTPUT" 2>/dev/null)
        CARRIER=$(jq -r '.carrier // "Unknown"' "$OUTPUT" 2>/dev/null)
        LINE_TYPE=$(jq -r '.line_type // "Unknown"' "$OUTPUT" 2>/dev/null)
        LOCATION=$(jq -r '.location // "Unknown"' "$OUTPUT" 2>/dev/null)
        
        if [ "$VALID" = "true" ]; then
            log "${GREEN}    [+] Valid number: Carrier=$CARRIER, Type=$LINE_TYPE, Location=$LOCATION${NC}"
        else
            log "${YELLOW}    [!] Number validation: Invalid or unknown${NC}"
        fi
    fi
}

# Veriphone - Phone validation
query_veriphone() {
    local PHONE="$1"
    local OUTPUT="$2"
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    
    log "${GREEN}    [*] Checking Veriphone...${NC}"
    
    if [ -z "$VERIPHONE_KEY" ]; then
        # Veriphone's v2 docs (https://veriphone.io/docs/v2) define 401 for a missing
        # key; its free plan still requires a registered key, so skip rather than query.
        log "${YELLOW}    [!] Veriphone API key not configured${NC}"
        echo '{"error": "API key not configured"}' > "$OUTPUT"
        return
    else
        query_api "$OUTPUT" Veriphone "https://api.veriphone.io/v2/verify?phone=$NORMALIZED&key=$VERIPHONE_KEY" || return
    fi

    if [ -s "$OUTPUT" ]; then
        VALID=$(jq -r '.phone_valid // false' "$OUTPUT" 2>/dev/null)
        CARRIER=$(jq -r '.carrier // "Unknown"' "$OUTPUT" 2>/dev/null)
        PHONE_TYPE=$(jq -r '.phone_type // "Unknown"' "$OUTPUT" 2>/dev/null)
        COUNTRY=$(jq -r '.country // "Unknown"' "$OUTPUT" 2>/dev/null)
        
        if [ "$VALID" = "true" ]; then
            log "${GREEN}    [+] Veriphone: Valid, Carrier=$CARRIER, Type=$PHONE_TYPE, Country=$COUNTRY${NC}"
        elif [ "$VALID" != "false" ]; then
            log "${YELLOW}    [!] Veriphone: Could not validate${NC}"
        else
            log "${YELLOW}    [!] Veriphone: Invalid number${NC}"
        fi
    fi
}

# AbstractAPI Phone Validation
query_abstractapi() {
    local PHONE="$1"
    local OUTPUT="$2"
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    
    log "${GREEN}    [*] Checking AbstractAPI...${NC}"
    
    if [ -z "$ABSTRACTAPI_KEY" ]; then
        log "${YELLOW}    [!] AbstractAPI key not configured${NC}"
        echo '{"error": "API key not configured"}' > "$OUTPUT"
        return
    fi
    
    query_api "$OUTPUT" AbstractAPI "https://phonevalidation.abstractapi.com/v1/?api_key=$ABSTRACTAPI_KEY&phone=$NORMALIZED" || return

    if [ -s "$OUTPUT" ]; then
        VALID=$(jq -r '.valid // false' "$OUTPUT" 2>/dev/null)
        CARRIER=$(jq -r '.carrier // "Unknown"' "$OUTPUT" 2>/dev/null)
        TYPE=$(jq -r '.type // "Unknown"' "$OUTPUT" 2>/dev/null)
        
        if [ "$VALID" = "true" ]; then
            log "${GREEN}    [+] AbstractAPI: Valid, Carrier=$CARRIER, Type=$TYPE${NC}"
        fi
    fi
}

# IntelX - Intelligence search
query_intelx() {
    local PHONE="$1"
    local OUTPUT="$2"
    
    log "${GREEN}    [*] Searching IntelX...${NC}"
    
    # Format phone for search (try multiple formats)
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    
    # Start search
    local search_err="${OUTPUT}.search.err" search_rc=0
    SEARCH_RESPONSE=$(private_intelx_search "$NORMALIZED" 2 2>"$search_err") || search_rc=$?

    if (( search_rc != 0 )); then
        log "${YELLOW}    [!] IntelX search request FAILED (curl exit ${search_rc}) — UNVERIFIED, see ${search_err}${NC}"
        : > "$OUTPUT"
        return
    fi

    SEARCH_ID=$(echo "$SEARCH_RESPONSE" | jq -r '.id // empty' 2>/dev/null)

    if [ -n "$SEARCH_ID" ]; then
        sleep 2
        local intelx_host="${INTELX_API_HOST:-2.intelx.io}"
        case "$intelx_host" in 2.intelx.io|free.intelx.io|public.intelx.io) ;; *) log "${YELLOW}    [!] INTELX_API_HOST must be 2.intelx.io, free.intelx.io or public.intelx.io${NC}"; return ;; esac
        query_api "$OUTPUT" "IntelX result" "https://${intelx_host}/phonebook/search/result?id=$SEARCH_ID" -H "x-key: $INTELX_KEY" || return

        if [ -s "$OUTPUT" ]; then
            RESULT_COUNT=$(jq -r '.selectors | length // 0' "$OUTPUT" 2>/dev/null)
            if [ "$RESULT_COUNT" -gt 0 ] 2>/dev/null; then
                log "${YELLOW}    [!] IntelX: Found $RESULT_COUNT related record(s)${NC}"
            else
                log "${GREEN}    [+] IntelX: No records found${NC}"
            fi
        fi
    else
        log "${YELLOW}    [!] IntelX search failed${NC}"
        echo '{"error": "search failed"}' > "$OUTPUT"
    fi
}

# LeakLookup - Check if phone appears in leaks
query_leaklookup() {
    local PHONE="$1"
    local OUTPUT="$2"
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    
    log "${GREEN}    [*] Checking LeakLookup...${NC}"
    
    query_api "$OUTPUT" LeakLookup "https://leak-lookup.com/api/search" -d "key=$LEAKLOOKUP_KEY&type=phone&query=$NORMALIZED" || return

    if [ -s "$OUTPUT" ]; then
        ERROR=$(jq -r '.error // "none"' "$OUTPUT" 2>/dev/null)
        if [ "$ERROR" = "false" ] || [ "$ERROR" = "none" ]; then
            MESSAGE=$(jq -r '.message // ""' "$OUTPUT" 2>/dev/null)
            if [ "$MESSAGE" != "Not found" ] && [ -n "$MESSAGE" ]; then
                log "${RED}    [!] LeakLookup: Phone found in data leaks!${NC}"
            else
                log "${GREEN}    [+] LeakLookup: No leaks found${NC}"
            fi
        fi
    fi
}

# Phone number type detection (basic)
detect_phone_type() {
    local PHONE="$1"
    local OUTPUT="$2"
    local NATIONAL; NATIONAL=$(get_national_number "$PHONE")
    
    log "${GREEN}    [*] Analyzing phone number format...${NC}"
    
    # US/Canada area code lookup (basic)
    local AREA_CODE="${NATIONAL:0:3}"
    local EXCHANGE="${NATIONAL:3:3}"
    
    # Non-geographic NANP service codes: 456 (inbound international) and the 5XX
    # personal-communications-service codes. Not a VoIP list (incomplete; see nanpa.com).
    VOIP_PREFIXES=("456" "500" "521" "522" "523" "524" "525" "526" "527" "528" "529" "533" "544" "566" "577" "588")
    
    # Toll-free prefixes
    TOLLFREE_PREFIXES=("800" "833" "844" "855" "866" "877" "888")
    
    # Premium rate
    PREMIUM_PREFIXES=("900")  # 976 is a premium *exchange* (NXX), not an area code
    
    PHONE_TYPE="Unknown"
    PHONE_NOTES=""
    
    # Check toll-free
    for prefix in "${TOLLFREE_PREFIXES[@]}"; do
        if [ "$AREA_CODE" = "$prefix" ]; then
            PHONE_TYPE="Toll-Free"
            PHONE_NOTES="Toll-free numbers are often used by businesses but also by scammers"
            break
        fi
    done
    
    # Check premium
    for prefix in "${PREMIUM_PREFIXES[@]}"; do
        if [ "$AREA_CODE" = "$prefix" ]; then
            PHONE_TYPE="Premium Rate"
            PHONE_NOTES="WARNING: Premium rate numbers charge high fees. Often used in scams."
            break
        fi
    done
    
    # Check VoIP indicators
    for prefix in "${VOIP_PREFIXES[@]}"; do
        if [ "$AREA_CODE" = "$prefix" ]; then
            PHONE_TYPE="Non-geographic service code"
            PHONE_NOTES="Non-geographic NANP code (456/5XX); line type must be confirmed with carrier data"
            break
        fi
    done
    
    # 983 is a geographic overlay of 303/720 (Denver, CO; in service since 2022),
    # not a VoIP-specific code, so no special classification is applied here.
    
    # Output findings
    cat << EOF > "$OUTPUT"
{
    "phone": "$PHONE",
    "normalized": "$(normalize_phone "$PHONE")",
    "area_code": "$AREA_CODE",
    "exchange": "$EXCHANGE",
    "detected_type": "$PHONE_TYPE",
    "notes": "$PHONE_NOTES"
}
EOF

    if [ "$PHONE_TYPE" != "Unknown" ]; then
        log "${YELLOW}    [!] Type detected: $PHONE_TYPE${NC}"
        [ -n "$PHONE_NOTES" ] && log "${YELLOW}    [!] Note: $PHONE_NOTES${NC}"
    else
        log "${GREEN}    [+] Standard landline/mobile format${NC}"
    fi
}

# Area code lookup (US/Canada)
lookup_area_code() {
    local PHONE="$1"
    local OUTPUT="$2"
    local NATIONAL; NATIONAL=$(get_national_number "$PHONE")
    local AREA_CODE="${NATIONAL:0:3}"
    
    log "${GREEN}    [*] Looking up area code $AREA_CODE...${NC}"
    
    # Query free area code API
    query_api "$OUTPUT" "Area code lookup" "https://www.randomphonenumbers.com/api/area-code/$AREA_CODE" || true
    
    # Also try npa-nxx database (if available)
    # Fallback: use static lookup for common codes
    
    case "$AREA_CODE" in
        983) LOCATION="Denver area, CO (overlay of 303/720)" ;;
        212) LOCATION="New York City, NY" ;;
        213) LOCATION="Los Angeles, CA" ;;
        312) LOCATION="Chicago, IL" ;;
        415) LOCATION="San Francisco, CA" ;;
        206) LOCATION="Seattle, WA" ;;
        305) LOCATION="Miami, FL" ;;
        404) LOCATION="Atlanta, GA" ;;
        713) LOCATION="Houston, TX" ;;
        972) LOCATION="Dallas, TX" ;;
        800|833|844|855|866|877|888) LOCATION="Toll-Free (Nationwide)" ;;
        900) LOCATION="Premium Rate" ;;
        *) LOCATION="Unknown - check carrier lookup" ;;
    esac
    
    log "${GREEN}    [+] Area Code $AREA_CODE: $LOCATION${NC}"
    
    # Append to output
    echo "{\"area_code\": \"$AREA_CODE\", \"location\": \"$LOCATION\"}" >> "$OUTPUT"
}

# Check spam databases (free sources)
check_spam_databases() {
    local PHONE="$1"
    local OUTPUT="$2"
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    
    log "${GREEN}    [*] Checking spam databases...${NC}"
    
    
    # Note: Most spam lookup sites require scraping or paid API
    # These are placeholder checks - implement based on available APIs
    
    # Check if there's a website with reports (basic check)
    # In practice, you'd scrape sites like:
    # - 800notes.com
    # - whocallsme.com
    # - shouldianswer.com
    # - nomorobo.com
    
    # For now, create a placeholder
    cat << EOF > "$OUTPUT"
{
    "phone": "$NORMALIZED",
    "spam_check_note": "Manual verification recommended on spam databases",
    "recommended_sites": [
        "https://800notes.com/Phone.aspx/$NORMALIZED",
        "https://www.whocallsme.com/Phone-Number.aspx/$AREA_CODE/$EXCHANGE/$LINE",
        "https://www.shouldianswer.com/phone-number/$NORMALIZED",
        "https://www.nomorobo.com/lookup/${NORMALIZED:0:3}-${NORMALIZED:3:3}-${NORMALIZED:6:4}"
    ]
}
EOF

    log "${GREEN}    [+] Spam database links generated (manual check recommended)${NC}"
}

# Search social media by phone (limited)
search_social_by_phone() {
    local PHONE="$1"
    local OUTPUT="$2"
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    
    log "${GREEN}    [*] Searching for social media associations...${NC}"
    
    # Note: Direct phone lookup on social media usually requires:
    # - Facebook Graph API (restricted)
    # - Paid people-search APIs
    # - Manual searching
    
    # Generate search URLs for manual investigation
    cat << EOF > "$OUTPUT"
{
    "phone": "$NORMALIZED",
    "manual_search_urls": {
        "google": "https://www.google.com/search?q=\"$NORMALIZED\"",
        "google_formatted": "https://www.google.com/search?q=\"$(format_phone "$PHONE")\"",
        "facebook": "https://www.facebook.com/search/top?q=$NORMALIZED",
        "linkedin": "https://www.linkedin.com/search/results/all/?keywords=$NORMALIZED",
        "twitter": "https://twitter.com/search?q=$NORMALIZED",
        "instagram": "https://www.google.com/search?q=site:instagram.com+\"$NORMALIZED\""
    },
    "note": "Social media phone lookup requires manual verification"
}
EOF

    log "${GREEN}    [+] Social media search URLs generated${NC}"
}

# Reverse phone lookup (using free services)
reverse_phone_lookup() {
    local PHONE="$1"
    local OUTPUT="$2"
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    
    log "${GREEN}    [*] Attempting reverse phone lookup...${NC}"
    
    # Generate links to free reverse lookup services
    cat << EOF > "$OUTPUT"
{
    "phone": "$NORMALIZED",
    "reverse_lookup_urls": {
        "whitepages": "https://www.whitepages.com/phone/1-${NORMALIZED:0:3}-${NORMALIZED:3:3}-${NORMALIZED:6:4}",
        "truepeoplesearch": "https://www.truepeoplesearch.com/results?phoneno=$NORMALIZED",
        "fastpeoplesearch": "https://www.fastpeoplesearch.com/${NORMALIZED:0:3}-${NORMALIZED:3:3}-${NORMALIZED:6:4}",
        "spydialer": "https://www.spydialer.com/results.aspx?phone=$NORMALIZED",
        "zlookup": "https://www.zlookup.com/reverse-phone-lookup/$NORMALIZED",
        "calleridtest": "https://www.calleridtest.com/look-up-phone-number.php?number=$NORMALIZED"
    },
    "note": "Free reverse lookups have limited data. Paid services like BeenVerified or Intelius provide more details."
}
EOF

    log "${GREEN}    [+] Reverse lookup URLs generated${NC}"
}


#############################################
# INVESTIGATE SINGLE PHONE NUMBER
#############################################
investigate_phone() {
    local PHONE="$1"
    local PHONE_SAFE; PHONE_SAFE=$(normalize_phone "$PHONE")
    local PHONE_DIR="$OUTPUT_DIR/$PHONE_SAFE"
    mkdir -p "$PHONE_DIR"
    
    phone_section "$(format_phone "$PHONE")"
    
    local NORMALIZED; NORMALIZED=$(normalize_phone "$PHONE")
    local COUNTRY_CODE; COUNTRY_CODE=$(get_country_code "$PHONE")
    local NATIONAL; NATIONAL=$(get_national_number "$PHONE")
    local AREA_CODE="${NATIONAL:0:3}"
    
    log "${GREEN}[*] Normalized: $NORMALIZED | Country: +$COUNTRY_CODE | Area Code: $AREA_CODE${NC}"
    
    #-----------------------------------------
    # Phone Format Analysis
    #-----------------------------------------
    log "${GREEN}[*] Analyzing phone number...${NC}"
    
    detect_phone_type "$PHONE" "$PHONE_DIR/phone_type.json"
    lookup_area_code "$PHONE" "$PHONE_DIR/area_code.json"
    
    #-----------------------------------------
    # Phone Validation APIs
    #-----------------------------------------
    log "${GREEN}[*] Running phone validation...${NC}"
    
    query_numverify "$PHONE" "$PHONE_DIR/numverify.json"
    sleep 1
    
    query_veriphone "$PHONE" "$PHONE_DIR/veriphone.json"
    sleep 1
    
    if [ -n "$ABSTRACTAPI_KEY" ]; then
        query_abstractapi "$PHONE" "$PHONE_DIR/abstractapi.json"
        sleep 1
    fi
    
    #-----------------------------------------
    # Leak & Intelligence Checks
    #-----------------------------------------
    log "${GREEN}[*] Checking leaks and intelligence sources...${NC}"
    
    query_leaklookup "$PHONE" "$PHONE_DIR/leaklookup.json"
    sleep 1
    
    if [ "$QUICK_MODE" = false ]; then
        query_intelx "$PHONE" "$PHONE_DIR/intelx.json"
        sleep 1
    fi
    
    #-----------------------------------------
    # Spam & Reputation
    #-----------------------------------------
    log "${GREEN}[*] Checking spam databases...${NC}"
    
    check_spam_databases "$PHONE" "$PHONE_DIR/spam_databases.json"
    
    #-----------------------------------------
    # Reverse Lookup & Social Media
    #-----------------------------------------
    if [ "$QUICK_MODE" = false ]; then
        log "${GREEN}[*] Generating lookup URLs...${NC}"
        
        reverse_phone_lookup "$PHONE" "$PHONE_DIR/reverse_lookup.json"
        search_social_by_phone "$PHONE" "$PHONE_DIR/social_search.json"
    fi
    
    #-----------------------------------------
    # Generate Phone Summary
    #-----------------------------------------
    log "${GREEN}[*] Generating phone summary...${NC}"
    
    # Extract key findings
    PHONE_TYPE="Unknown"
    CARRIER="Unknown"
    LOCATION="Unknown"
    VALID="Unknown"
    LEAK_FOUND="No"
    
    if [ -s "$PHONE_DIR/phone_type.json" ]; then
        PHONE_TYPE=$(jq -r '.detected_type // "Unknown"' "$PHONE_DIR/phone_type.json" 2>/dev/null)
        [ -z "$PHONE_TYPE" ] && PHONE_TYPE="Unknown"
    fi
    
    if [ -s "$PHONE_DIR/veriphone.json" ]; then
        CARRIER=$(jq -r '.carrier // "Unknown"' "$PHONE_DIR/veriphone.json" 2>/dev/null)
        VALID=$(jq -r '.phone_valid // "Unknown"' "$PHONE_DIR/veriphone.json" 2>/dev/null)
        [ -z "$CARRIER" ] && CARRIER="Unknown"
    fi
    
    if [ -s "$PHONE_DIR/numverify.json" ]; then
        NV_CARRIER=$(jq -r '.carrier // ""' "$PHONE_DIR/numverify.json" 2>/dev/null)
        NV_LOCATION=$(jq -r '.location // ""' "$PHONE_DIR/numverify.json" 2>/dev/null)
        [ -n "$NV_CARRIER" ] && [ "$NV_CARRIER" != "null" ] && CARRIER="$NV_CARRIER"
        [ -n "$NV_LOCATION" ] && [ "$NV_LOCATION" != "null" ] && LOCATION="$NV_LOCATION"
    fi
    
    if [ -s "$PHONE_DIR/leaklookup.json" ]; then
        LL_MSG=$(jq -r '.message // "Not found"' "$PHONE_DIR/leaklookup.json" 2>/dev/null)
        if [ "$LL_MSG" != "Not found" ] && [ -n "$LL_MSG" ]; then
            LEAK_FOUND="Yes"
        fi
    fi
    
    cat << EOF > "$PHONE_DIR/SUMMARY.txt"
╔═══════════════════════════════════════════════════════════════════════════╗
║                   PHONE NUMBER INVESTIGATION SUMMARY                      ║
╚═══════════════════════════════════════════════════════════════════════════╝

Phone Number: $(format_phone "$PHONE")
Normalized: $NORMALIZED
Country Code: +$COUNTRY_CODE
Area Code: $AREA_CODE
Investigated: $(date)

═══════════════════════════════════════════════════════════════════════════
QUICK FINDINGS
═══════════════════════════════════════════════════════════════════════════
Phone Type: $PHONE_TYPE
Carrier: $CARRIER
Location: $LOCATION
Valid Number: $VALID
Found in Leaks: $LEAK_FOUND

═══════════════════════════════════════════════════════════════════════════
PHONE TYPE ANALYSIS
═══════════════════════════════════════════════════════════════════════════
$(cat "$PHONE_DIR/phone_type.json" 2>/dev/null | jq '.' 2>/dev/null || cat "$PHONE_DIR/phone_type.json" 2>/dev/null)

═══════════════════════════════════════════════════════════════════════════
VERIPHONE VALIDATION
═══════════════════════════════════════════════════════════════════════════
$(cat "$PHONE_DIR/veriphone.json" 2>/dev/null)

═══════════════════════════════════════════════════════════════════════════
NUMVERIFY VALIDATION
═══════════════════════════════════════════════════════════════════════════
$(cat "$PHONE_DIR/numverify.json" 2>/dev/null)

═══════════════════════════════════════════════════════════════════════════
LEAKLOOKUP
═══════════════════════════════════════════════════════════════════════════
$(cat "$PHONE_DIR/leaklookup.json" 2>/dev/null)

═══════════════════════════════════════════════════════════════════════════
SPAM DATABASE LINKS
═══════════════════════════════════════════════════════════════════════════
$(cat "$PHONE_DIR/spam_databases.json" 2>/dev/null | jq -r '.recommended_sites[]' 2>/dev/null || cat "$PHONE_DIR/spam_databases.json" 2>/dev/null)

═══════════════════════════════════════════════════════════════════════════
REVERSE LOOKUP URLS (Manual Check)
═══════════════════════════════════════════════════════════════════════════
$(cat "$PHONE_DIR/reverse_lookup.json" 2>/dev/null | jq -r '.reverse_lookup_urls | to_entries[] | "\(.key): \(.value)"' 2>/dev/null || echo "Not generated (use without -q flag)")

═══════════════════════════════════════════════════════════════════════════
SOCIAL MEDIA SEARCH URLS
═══════════════════════════════════════════════════════════════════════════
$(cat "$PHONE_DIR/social_search.json" 2>/dev/null | jq -r '.manual_search_urls | to_entries[] | "\(.key): \(.value)"' 2>/dev/null || echo "Not generated (use without -q flag)")

═══════════════════════════════════════════════════════════════════════════
NOTES
═══════════════════════════════════════════════════════════════════════════
$(jq -r '.notes // ""' "$PHONE_DIR/phone_type.json" 2>/dev/null)

═══════════════════════════════════════════════════════════════════════════
FILES GENERATED
═══════════════════════════════════════════════════════════════════════════
$(ls -la "$PHONE_DIR"/)

EOF

    log "${GREEN}[+] Phone $PHONE investigation complete${NC}"
}


#############################################
# MAIN EXECUTION
#############################################
section "Phone Number Investigation"

if [ "$PARALLEL_MODE" = true ] && [ ${#PHONES[@]} -gt 1 ]; then
    log "${YELLOW}[*] Running in PARALLEL mode (max $MAX_PARALLEL simultaneous)${NC}"
    
    job_count=0
    for PHONE in "${PHONES[@]}"; do
        investigate_phone "$PHONE" &
        job_count=$((job_count + 1))
        
        if [ $job_count -ge $MAX_PARALLEL ]; then
            wait -n 2>/dev/null || wait
            job_count=$((job_count - 1))
        fi
    done
    wait
else
    PHONE_COUNT=0
    for PHONE in "${PHONES[@]}"; do
        PHONE_COUNT=$((PHONE_COUNT + 1))
        log ""
        log "${YELLOW}[*] Investigating phone $PHONE_COUNT of ${#PHONES[@]}: $(format_phone "$PHONE")${NC}"
        investigate_phone "$PHONE"
    done
fi


#############################################
# Generate Master Summary
#############################################
section "Generating Master Summary Report"

SUMMARY_FILE="$OUTPUT_DIR/MASTER_SUMMARY.txt"

cat << EOF > "$SUMMARY_FILE"
╔═══════════════════════════════════════════════════════════════════════════╗
║             PHONE NUMBER INVESTIGATION MASTER REPORT v1.0                 ║
║                    Pacific Northwest Computers                            ║
╚═══════════════════════════════════════════════════════════════════════════╝

Report Generated: $(date)
Investigation ID: $TIMESTAMP
Total Phone Numbers Investigated: ${#PHONES[@]}

═══════════════════════════════════════════════════════════════════════════
PHONE NUMBERS INVESTIGATED
═══════════════════════════════════════════════════════════════════════════
EOF

for PHONE in "${PHONES[@]}"; do
    echo "  - $(format_phone "$PHONE")" >> "$SUMMARY_FILE"
done

cat << EOF >> "$SUMMARY_FILE"

═══════════════════════════════════════════════════════════════════════════
APIs & SOURCES QUERIED
═══════════════════════════════════════════════════════════════════════════
- NumVerify          (Phone validation & carrier lookup)
- Veriphone          (Phone validation)
- AbstractAPI        (Phone validation - if configured)
- LeakLookup         (Data leak search)
- IntelX             (Intelligence search)
- Area Code Database (Location lookup)
- Spam Databases     (Manual verification links)
- Reverse Lookup     (People search links)
- Social Media       (Search URL generation)

═══════════════════════════════════════════════════════════════════════════
PHONE TYPE INDICATORS
═══════════════════════════════════════════════════════════════════════════
- VoIP/Virtual: Often anonymous, easy to obtain, common in scams
- Toll-Free (800, etc.): Business numbers, but also used by scammers
- Premium (900 area code; 976 exchanges): WARNING - Charges apply, often scams
- Mobile: Standard cell phone
- Landline: Traditional phone line

EOF

# Add each phone's summary
for PHONE in "${PHONES[@]}"; do
    PHONE_SAFE=$(normalize_phone "$PHONE")
    if [ -f "$OUTPUT_DIR/$PHONE_SAFE/SUMMARY.txt" ]; then
        echo "" >> "$SUMMARY_FILE"
        cat "$OUTPUT_DIR/$PHONE_SAFE/SUMMARY.txt" >> "$SUMMARY_FILE"
    fi
done

cat << EOF >> "$SUMMARY_FILE"

═══════════════════════════════════════════════════════════════════════════
RECOMMENDED ACTIONS
═══════════════════════════════════════════════════════════════════════════
1. If VoIP/Virtual - Higher suspicion, commonly used in fraud
2. If found in leaks - Associated with compromised accounts
3. Check spam databases manually using provided URLs
4. Use reverse lookup to find potential owner information
5. Report scam numbers to:
   - FTC: reportfraud.ftc.gov
   - FCC: fcc.gov/consumers/guides/stop-unwanted-robocalls-and-texts
   - Carrier: Forward spam texts to 7726 (SPAM)

═══════════════════════════════════════════════════════════════════════════
                              END OF REPORT
═══════════════════════════════════════════════════════════════════════════
EOF

log "${GREEN}[+] Master summary: $SUMMARY_FILE${NC}"


#############################################
# Complete
#############################################
section "Investigation Complete!"

log "All results saved to: ${GREEN}$OUTPUT_DIR/${NC}"
log ""
log "Quick commands:"
log "  ${CYAN}cat $OUTPUT_DIR/MASTER_SUMMARY.txt${NC}"
log ""
log "Phone numbers investigated: ${#PHONES[@]}"
for PHONE in "${PHONES[@]}"; do
    PHONE_SAFE=$(normalize_phone "$PHONE")
    log "  - $(format_phone "$PHONE") -> $OUTPUT_DIR/$PHONE_SAFE/"
done
log ""
log "${GREEN}Investigation completed: $(date)${NC}"
