#!/usr/bin/env bash
# =============================================================================
#  PNWC ULTIMATE CYBERSECURITY MASTER GUIDE — Linux Tool Installer
#  github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE
# =============================================================================
#  Supports: Debian · Ubuntu · Kali · Parrot · BackBox (apt)
#            Arch · BlackArch · Manjaro  (pacman / blackarch repo)
#            Fedora · RHEL · CentOS · Rocky (dnf)
#  Many pacman security-tool names exist only in the BlackArch repo, not Arch's
#  official repos. dnf names are not all verified against current Fedora/RHEL/EPEL
#  repos. A package the package manager cannot find is skipped and listed in the summary.
# =============================================================================
#  Usage:
#    chmod +x pnwc_install_tools.sh
#    sudo ./pnwc_install_tools.sh [OPTIONS]
#
#  Options:
#    --all          Install every category (default)
#    --recon        Recon & OSINT only
#    --web          Web application tools only
#    --network      Network tools only
#    --exploit      Exploitation frameworks only
#    --password     Password & credential tools only
#    --wireless     Wireless tools only
#    --forensics    Forensics & RE tools only
#    --defense      IDS/IPS & monitoring tools only
#    --hardware     Hardware, embedded & RF tools only
#    --wordlists    Wordlists & reference data only
#    --pnwc         PNWC custom scripts only
#    --dev          Development dependencies only
#    --allow-unpinned  LAB ONLY: permit pip/go/git/gem installs that have no pin
#    --print-pins   After installing, print proposed pins for unpinned items
#    --help         Show this help
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# trusted_file FILE — this script runs as root and reads these helper files, so
# refuse symlinks and anything writable by group/others.
trusted_file() {
    local f="$1" mode
    [[ -f "$f" && ! -L "$f" ]] || return 1
    mode=$(stat -c '%a' -- "$f") || return 1
    (( (8#$mode & 8#022) == 0 ))
}

if ! trusted_file "$SCRIPT_DIR/lib/safe_install.sh"; then
    echo "[-] Scripts/lib/safe_install.sh is missing, is a symlink, or is writable by others; refusing to continue." >&2
    exit 1
fi
# shellcheck source=lib/safe_install.sh
source "$SCRIPT_DIR/lib/safe_install.sh"

PINS_FILE="${PNWC_PINS_FILE:-$SCRIPT_DIR/tool_pins.conf}"
if ! trusted_file "$PINS_FILE"; then
    echo "[-] Pin file is missing, is a symlink, or is writable by group/others; refusing to continue." >&2
    exit 1
fi
# shellcheck disable=SC2034  # appended to by lib/safe_install.sh
UNPINNED_USED=()   # items installed without a pin (only with --allow-unpinned)
PRINT_PINS=0

# ── Colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

# ── Globals ───────────────────────────────────────────────────────────────────
LOGFILE="/var/log/pnwc_install_$(date +%Y%m%d_%H%M%S).log"
INSTALL_DIR="/opt/pnwc-tools"
FAILED_TOOLS=()
SKIPPED_TOOLS=()
MANUAL_TOOLS=()   # tools that intentionally need manual/Docker setup

# ── Helper functions ──────────────────────────────────────────────────────────
banner() {
    echo -e "${CYAN}${BOLD}"
    cat << 'EOF'
  ██████╗ ███╗   ██╗██╗    ██╗ ██████╗
  ██╔══██╗████╗  ██║██║    ██║██╔════╝
  ██████╔╝██╔██╗ ██║██║ █╗ ██║██║
  ██╔═══╝ ██║╚██╗██║██║███╗██║██║
  ██║     ██║ ╚████║╚███╔███╔╝╚██████╗
  ╚═╝     ╚═╝  ╚═══╝ ╚══╝╚══╝  ╚═════╝
  ULTIMATE CYBERSECURITY MASTER GUIDE
  Cross-Distro Tool Installer v2.0
EOF
    echo -e "${RESET}"
}

info()    { echo -e "${CYAN}[*]${RESET} $*" | tee -a "$LOGFILE"; }
ok()      { echo -e "${GREEN}[+]${RESET} $*" | tee -a "$LOGFILE"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*" | tee -a "$LOGFILE"; }
error()   { echo -e "${RED}[-]${RESET} $*" | tee -a "$LOGFILE"; }
section() { echo -e "\n${BOLD}${YELLOW}══ $* ══${RESET}\n" | tee -a "$LOGFILE"; }

usage() {
    echo -e "${BOLD}Usage:${RESET} sudo $0 [OPTIONS]"
    grep '^#    --' "$0" | sed 's/#/   /'
    exit "${1:-0}"
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        error "This script must be run as root. Use: sudo $0"
        exit 1
    fi
}

# ── Distro detection ──────────────────────────────────────────────────────────
detect_distro() {
    if [[ -f /etc/os-release ]]; then
        source /etc/os-release
        DISTRO_ID="${ID,,}"
        DISTRO_LIKE="${ID_LIKE:-}"
        DISTRO_LIKE="${DISTRO_LIKE,,}"
    else
        DISTRO_ID="unknown"
        DISTRO_LIKE=""
    fi

    # Normalise to a package-manager family
    if [[ "$DISTRO_ID" =~ ^(kali|parrot|ubuntu|debian|backbox|linuxmint|pop|elementary)$ ]] \
       || [[ "$DISTRO_LIKE" =~ debian|ubuntu ]]; then
        PKG_MGR="apt"
    elif [[ "$DISTRO_ID" =~ ^(arch|blackarch|manjaro|garuda|endeavouros)$ ]] \
         || [[ "$DISTRO_LIKE" =~ arch ]]; then
        PKG_MGR="pacman"
    elif [[ "$DISTRO_ID" =~ ^(fedora|rhel|centos|rocky|alma|ol)$ ]] \
         || [[ "$DISTRO_LIKE" =~ fedora|rhel ]]; then
        PKG_MGR="dnf"
    else
        warn "Unrecognised distro '$DISTRO_ID'. Attempting apt…"
        PKG_MGR="apt"
    fi

    info "Detected distro: ${BOLD}$DISTRO_ID${RESET} → package manager: ${BOLD}$PKG_MGR${RESET}"
}

# ── Package manager wrappers ──────────────────────────────────────────────────
pkg_update() {
    info "Updating package index…"
    case "$PKG_MGR" in
        apt)    apt-get update -qq ;;
        pacman)
            warn "Arch requires a full upgrade before installing tools."
            warn "Run sudo pacman -Syu, then rerun this installer and confirm."
            local answer
            read -r -p "Have you completed a successful full upgrade now? [y/N] " answer || return 1
            [[ "$answer" == y || "$answer" == Y ]] || return 1
            # Do not refresh metadata separately: use the database from that upgrade.
            ;;
        dnf)    dnf check-update -q || true ;;
    esac
}

# Record why a package did not install. "Not in the repos" is a skip; a package that
# exists but failed (dpkg lock, no network, no space, dependency conflict) is a failure.
pkg_not_installed() {
    local pkg="$1" known=1
    case "$PKG_MGR" in
        apt)    apt-cache show "$pkg" > /dev/null 2>&1 || known=0 ;;
        pacman) pacman -Si "$pkg" > /dev/null 2>&1 || pacman -Sg "$pkg" 2>/dev/null | grep -q . || known=0 ;;
        dnf)    dnf -q info "$pkg" > /dev/null 2>&1 || dnf -q group info "${pkg#@}" > /dev/null 2>&1 || known=0 ;;
    esac
    if (( known )); then
        warn "  $pkg is in the $PKG_MGR repos but did not install; see $LOGFILE"
        FAILED_TOOLS+=("$pkg ($PKG_MGR install failed)")
    else
        warn "  $pkg not found in $PKG_MGR repos — skipping"
        SKIPPED_TOOLS+=("$pkg")
    fi
}

# Install one or more packages, continuing past per-package errors
pkg_install() {
    for pkg in "$@"; do
        info "  Installing package: $pkg"
        case "$PKG_MGR" in
            apt)
                if apt-get install -y -qq "$pkg" >> "$LOGFILE" 2>&1; then
                    ok "  $pkg installed"
                else
                    pkg_not_installed "$pkg"
                fi
                ;;
            pacman)
                if pacman -S --noconfirm --needed "$pkg" >> "$LOGFILE" 2>&1; then
                    ok "  $pkg installed"
                else
                    pkg_not_installed "$pkg"
                fi
                ;;
            dnf)
                if dnf install -y -q "$pkg" >> "$LOGFILE" 2>&1; then
                    ok "  $pkg installed"
                else
                    pkg_not_installed "$pkg"
                fi
                ;;
        esac
    done
}

# fetch_rockyou — install rockyou.txt only if its SHA-256 is pinned.
fetch_rockyou() {
    local d
    safe_mktemp_dir d
    mkdir -p /usr/share/wordlists
    if fetch_pinned rockyou any \
        "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt" \
        "$d/rockyou.txt"; then
        install -m 0644 "$d/rockyou.txt" /usr/share/wordlists/rockyou.txt && ok "rockyou.txt installed"
    else
        warn "rockyou.txt not installed (pin its SHA-256, or install your distro's wordlists package)"
    fi
    return 0
}

# Link an already-executable script without changing its pinned checkout.
make_symlink() {
    local name="$1"
    local path="$2"
    if [[ -f "$path" ]]; then
        if [[ -x "$path" ]]; then
            ln -sf "$path" "/usr/local/bin/$name" && ok "  Symlink: /usr/local/bin/$name → $path"
        else
            warn "  $name is not executable in the verified checkout"
            FAILED_TOOLS+=("$name (not executable)")
        fi
    fi
}

# Python source tools must keep using their dependency environment after this
# installer exits. Publish a wrapper atomically, replacing an old symlink rather
# than following it and overwriting a file inside the pinned checkout.
make_python_launcher() {
    local name="$1" path="$2" bindir="${3:-/usr/local/bin}" stage
    [[ -f "$path" ]] || { FAILED_TOOLS+=("$name (entrypoint missing)"); return 1; }
    stage=$(mktemp "$bindir/.pnwc-launcher.XXXXXXXX") || return 1
    if printf '#!/usr/bin/env bash\nexec %q %q "$@"\n' "$(_pnwc_venv_python)" "$path" > "$stage" \
        && chmod 755 "$stage" && mv -fT -- "$stage" "$bindir/$name"; then
        ok "  Launcher: $bindir/$name → $path"
    else
        rm -f -- "$stage"
        FAILED_TOOLS+=("$name (launcher)")
        return 1
    fi
}

# ── Setup BlackArch / Kali extra repos ───────────────────────────────────────
setup_extra_repos() {
    section "Extra Repository Setup"
    case "$PKG_MGR" in
        apt)
            # Remove stale zeek OpenSUSE apt source added by older versions of this script
            rm -f /etc/apt/sources.list.d/zeek.list /etc/apt/trusted.gpg.d/zeek.gpg 2>/dev/null || true
            apt-get update -qq >> "$LOGFILE" 2>&1 || true
            # Kali rolling already has everything; for Ubuntu/Debian add Kali repo tools
            if [[ "$DISTRO_ID" != "kali" ]] && [[ "$DISTRO_ID" != "parrot" ]]; then
                warn "Non-Kali Debian-based system detected."
                warn "Some tools may be unavailable. Consider using Kali/Parrot for full coverage."
            fi
            ;;
        pacman)
            if ! grep -q '\[blackarch\]' /etc/pacman.conf 2>/dev/null; then
                warn "BlackArch is not configured; using existing repositories only."
                warn "To add it, follow upstream instructions and complete a full upgrade before rerunning."
            else
                ok "BlackArch repo already configured"
            fi
            ;;
        dnf)
            # Enable EPEL for extra packages on RHEL-based
            dnf install -y -q epel-release >> "$LOGFILE" 2>&1 || true
            ok "EPEL repo enabled (if applicable)"
            ;;
    esac
}

# ── Directory setup ───────────────────────────────────────────────────────────
setup_dirs() {
    mkdir -p "$INSTALL_DIR"/{osint,wireless,exploit,forensics,wordlists,web}
    ok "Created tool directories under $INSTALL_DIR"
}

# =============================================================================
#  INSTALLATION CATEGORIES
# =============================================================================

# ── 1. Development dependencies ───────────────────────────────────────────────
install_dev() {
    section "Development Dependencies"
    case "$PKG_MGR" in
        apt)
            pkg_install \
                build-essential git curl wget python3 python3-pip python3-venv \
                python3-dev libssl-dev libffi-dev ruby ruby-dev golang \
                nodejs npm cargo libpcap-dev libnet1-dev libnl-3-dev \
                libnl-genl-3-dev cmake automake autoconf libtool pkg-config \
                swig zlib1g-dev libusb-dev libusb-1.0-0-dev libbluetooth-dev \
                default-jre default-jdk jq vim tmux screen
            # Debian's docker.io declares Conflicts: docker-ce, and docker-compose declares
            # Conflicts: docker-compose-plugin; apt-get -y would remove Docker's own packages.
            if dpkg-query -W -f='${Status}' docker-ce docker-compose-plugin 2>/dev/null | grep -q "install ok installed"; then
                warn "  docker-ce/docker-compose-plugin present — not installing docker.io/docker-compose"
                SKIPPED_TOOLS+=("docker.io docker-compose (Docker CE packages already installed)")
            else
                pkg_install docker.io docker-compose
            fi
            ;;
        pacman)
            pkg_install \
                base-devel git curl wget python python-pip python-virtualenv \
                ruby go nodejs npm rust cmake automake autoconf libtool \
                libpcap libnet libnl swig zlib libusb bluez-libs jre-openjdk \
                jdk25-openjdk docker docker-compose jq vim tmux screen
            ;;
        dnf)
            pkg_install \
                "@Development Tools" git curl wget python3 python3-pip \
                python3-devel openssl-devel libffi-devel ruby ruby-devel \
                golang nodejs npm cargo cmake automake autoconf libtool \
                libpcap-devel libnl3-devel swig zlib-devel libusb-devel \
                java-25-openjdk-devel docker docker-compose jq vim tmux screen
            ;;
    esac

    # Keep Python dependencies out of the distribution-managed interpreter.
    python3 -m venv "$INSTALL_DIR/venv" || {
        error "Cannot create tool environment; install your distro's Python venv package."
        return 1
    }
    export PATH="$INSTALL_DIR/venv/bin:$PATH"
    local bootstrap=() b
    for b in pip setuptools wheel pipx; do
        resolve_pip "$b" || { error "Cannot prepare isolated Python tooling: no usable pin for $b"; return 1; }
        bootstrap+=("$PIP_SPEC")
    done
    "$INSTALL_DIR/venv/bin/python" -m pip install --upgrade "${bootstrap[@]}" >> "$LOGFILE" 2>&1 || {
        error "Cannot prepare isolated Python tooling"
        return 1
    }
    info "Python tools: $INSTALL_DIR/venv/bin (add this directory to your PATH for later sessions)"

    # Go path
    mkdir -p /opt/go/{bin,pkg,src}
    export GOPATH=/opt/go
    export PATH="$PATH:/opt/go/bin"
    ok "GOPATH set to /opt/go"
    info "Go tools: /opt/go/bin (add this directory to your PATH for later sessions)"
}

# ── 2. Recon & OSINT ──────────────────────────────────────────────────────────
install_recon() {
    section "Reconnaissance & OSINT Tools"

    # Package manager
    case "$PKG_MGR" in
        apt)    pkg_install nmap masscan dnsutils whois traceroute netdiscover \
                            recon-ng theharvester amass spiderfoot metagoofil ;;
        pacman) pkg_install nmap masscan bind whois traceroute netdiscover \
                            recon-ng theharvester amass ;;
        dnf)    pkg_install nmap masscan bind-utils whois traceroute netdiscover ;;
    esac

    # Python OSINT tools (theHarvester covered by pkg_install above; Photon/metagoofil have no PyPI package)
    # maigret and osrframework use pipx for isolation — they conflict with system packages when pip-installed as root
    pip_install shodan censys holehe h8mail
    pipx_install maigret osrframework

    # theHarvester — the pinned upstream commit has no requirements/base.txt or
    # top-level theHarvester.py; it is a uv/pyproject project requiring Python >= 3.14.
    # Use the distro package (installed above where available) or upstream's uv steps.
    if ! command -v theHarvester &>/dev/null; then
        MANUAL_TOOLS+=("theHarvester (apt install theharvester on Kali, or clone https://github.com/laramies/theHarvester and run: uv sync && uv run theHarvester -h)")
    fi

    # Photon — no setup.py/pyproject.toml; must be run directly
    git_clone_tool "Photon" "https://github.com/s0md3v/Photon.git"
    if [[ "$GIT_TOOL_READY" == 1 ]]; then
        "$INSTALL_DIR/venv/bin/python" -m pip install -q -r "$INSTALL_DIR/Photon/requirements.txt" >> "$LOGFILE" 2>&1 \
            && make_python_launcher "photon" "$INSTALL_DIR/Photon/photon.py" \
            || { warn "Photon requirements install failed"; FAILED_TOOLS+=("Photon"); }
    fi

    # Metagoofil — laramies/metagoofil (last commit 2015, the former git:metagoofil
    # source) is Python 2 code and does not run under Python 3, so it is no longer
    # cloned. Kali's metagoofil package is built from the Python 3 fork
    # github.com/opsdisk/metagoofil, which is archived upstream.
    if ! command -v metagoofil &>/dev/null; then
        MANUAL_TOOLS+=("metagoofil (Kali: apt install metagoofil; Python 3 source is the archived https://github.com/opsdisk/metagoofil)")
    fi

    # Sherlock — at the pinned commit the code is the sherlock_project package
    # (entry point sherlock_project.sherlock:main), so install the checkout into the venv.
    git_clone_tool "sherlock" "https://github.com/sherlock-project/sherlock.git"
    if [[ "$GIT_TOOL_READY" == 1 ]]; then
        "$INSTALL_DIR/venv/bin/python" -m pip install -q "$INSTALL_DIR/sherlock" >> "$LOGFILE" 2>&1 \
            && ln -sf "$INSTALL_DIR/venv/bin/sherlock" /usr/local/bin/sherlock \
            || { warn "Sherlock install failed"; FAILED_TOOLS+=("sherlock"); }
    fi

    # SpiderFoot (if not in packages)
    if ! command -v spiderfoot &>/dev/null; then
        git_clone_tool "spiderfoot" "https://github.com/smicallef/spiderfoot.git"
        if [[ "$GIT_TOOL_READY" == 1 ]]; then
            "$INSTALL_DIR/venv/bin/python" -m pip install -q -r "$INSTALL_DIR/spiderfoot/requirements.txt" >> "$LOGFILE" 2>&1 \
                && make_python_launcher "spiderfoot" "$INSTALL_DIR/spiderfoot/sf.py" \
                || { warn "SpiderFoot requirements install failed"; FAILED_TOOLS+=("spiderfoot"); }
        fi
    fi

    # PhoneInfoga — go install fails (web assets not bundled); use a prebuilt release
    # binary, verified against a pinned SHA-256 before it is unpacked or installed.
    if ! command -v phoneinfoga &>/dev/null && release_prereqs phoneinfoga; then
        local pi_arch="x86_64"
        [[ "$REL_ARCH" == arm64 ]] && pi_arch="arm64"
        install_release_member phoneinfoga \
            "https://github.com/sundowndev/phoneinfoga/releases/download/${REL_VER}/phoneinfoga_Linux_${pi_arch}.tar.gz" \
            "$REL_ARCH" phoneinfoga /usr/local/bin
    fi

    # Amass (Go)
    go_install "github.com/owasp-amass/amass/v5/cmd/amass"

    # Subfinder (Go — ProjectDiscovery)
    go_install "github.com/projectdiscovery/subfinder/v2/cmd/subfinder"

    # httpx (Go — ProjectDiscovery; no v2 module prefix)
    go_install "github.com/projectdiscovery/httpx/cmd/httpx"

    # dnsx (Go — ProjectDiscovery)
    go_install "github.com/projectdiscovery/dnsx/cmd/dnsx"

    # katana (Go — ProjectDiscovery web crawler)
    go_install "github.com/projectdiscovery/katana/cmd/katana"

    # Recon-ng
    git_clone_tool "recon-ng" "https://github.com/lanmaster53/recon-ng.git"
    if [[ "$GIT_TOOL_READY" == 1 ]]; then
        "$INSTALL_DIR/venv/bin/python" -m pip install -q -r "$INSTALL_DIR/recon-ng/REQUIREMENTS" >> "$LOGFILE" 2>&1 \
            && make_python_launcher "recon-ng" "$INSTALL_DIR/recon-ng/recon-ng" \
            || { warn "recon-ng requirements install failed"; FAILED_TOOLS+=("recon-ng"); }
    fi

    ok "Recon & OSINT tools installed"
}

# ── 3. Network Tools ──────────────────────────────────────────────────────────
install_network() {
    section "Network Analysis & Attack Tools"

    case "$PKG_MGR" in
        apt)
            pkg_install \
                wireshark tshark tcpdump netcat-openbsd ncat socat \
                bettercap arpwatch net-tools iproute2 iputils-ping \
                p0f ettercap-text-only dsniff hping3 \
                yersinia macchanger proxychains4 sshuttle \
                openvpn wireguard tor torsocks
            ;;
        pacman)
            pkg_install \
                wireshark-qt wireshark-cli tcpdump openbsd-netcat nmap socat \
                bettercap arpwatch net-tools iproute2 iputils \
                p0f ettercap dsniff hping macchanger \
                proxychains-ng sshuttle openvpn wireguard-tools tor
            ;;
        dnf)
            pkg_install \
                wireshark tshark tcpdump ncat socat net-tools iproute \
                nmap masscan hping3 macchanger proxychains-ng openvpn tor
            ;;
    esac

    # Bettercap (Go)
    if ! command -v bettercap &>/dev/null; then
        go_install "github.com/bettercap/bettercap/v2"
    fi

    # Responder
    git_clone_tool "Responder" "https://github.com/lgandx/Responder.git"
    if [[ "$GIT_TOOL_READY" == 1 ]]; then
        make_python_launcher "responder" "$INSTALL_DIR/Responder/Responder.py"
    fi

    # NetExec — Kali apt has 'netexec'. NetExec is not published on PyPI; upstream
    # installs from git (pipx install git+https://github.com/Pennyw0rth/NetExec). The venv
    # fallback installs that git source at the reviewed git:NetExec commit only; with no
    # valid commit pin it is a MANUAL entry (--allow-unpinned does not enable a branch-head install).
    if ! command -v nxc &>/dev/null; then
        if [[ "$PKG_MGR" == "apt" ]] && apt-get install -y -qq netexec >> "$LOGFILE" 2>&1; then
            ok "NetExec installed via apt"
        elif [[ ! -x /opt/netexec-env/bin/nxc ]]; then
            local nxc_commit
            if nxc_commit=$(pin_get "git:NetExec") && safe_is_commit "$nxc_commit"; then
                python3 -m venv --clear /opt/netexec-env >> "$LOGFILE" 2>&1 \
                    && /opt/netexec-env/bin/pip install -q "git+https://github.com/Pennyw0rth/NetExec@${nxc_commit}" >> "$LOGFILE" 2>&1 \
                    && ln -sf /opt/netexec-env/bin/nxc /usr/local/bin/nxc \
                    && ln -sf /opt/netexec-env/bin/netexec /usr/local/bin/netexec \
                    && ok "NetExec installed from pinned git source" || { warn "NetExec install failed"; FAILED_TOOLS+=("NetExec"); }
            else
                MANUAL_TOOLS+=("NetExec (no valid git:NetExec commit pin; see https://github.com/Pennyw0rth/NetExec)")
            fi
        fi
    fi
    git_clone_tool "NetExec" "https://github.com/Pennyw0rth/NetExec.git"

    # Evil-WinRM
    if command -v gem &>/dev/null; then
        local ew_ver ew_rc
        ew_ver=$(pin_get "gem:evil-winrm") && ew_rc=0 || ew_rc=$?
        if (( ew_rc == 2 )) || { (( ew_rc == 0 )) && ! safe_is_version "$ew_ver"; }; then
            error "  invalid pin for gem:evil-winrm"; FAILED_TOOLS+=("gem:evil-winrm (invalid pin)")
        elif (( ew_rc == 0 )); then
            gem install evil-winrm -v "$ew_ver" --quiet >> "$LOGFILE" 2>&1 && ok "evil-winrm installed" \
                || { warn "evil-winrm gem install failed"; FAILED_TOOLS+=("gem:evil-winrm"); }
        elif unpinned_ok "gem:evil-winrm"; then
            gem install evil-winrm --quiet >> "$LOGFILE" 2>&1 && ok "evil-winrm installed (unpinned)" \
                || { warn "evil-winrm gem install failed"; FAILED_TOOLS+=("gem:evil-winrm"); }
        fi
    fi

    ok "Network tools installed"
}

# ── 4. Web Application Security ───────────────────────────────────────────────
install_web() {
    section "Web Application Security Tools"

    case "$PKG_MGR" in
        apt)    pkg_install nikto sqlmap dirb dirbuster wfuzz zaproxy ;;
        pacman) pkg_install nikto sqlmap dirb wfuzz ;;
        dnf)    pkg_install nikto sqlmap ;;
    esac

    # Gobuster (Go)
    go_install "github.com/OJ/gobuster/v3"

    # ffuf (Go)
    go_install "github.com/ffuf/ffuf/v2"

    # Nuclei (Go — ProjectDiscovery)
    go_install "github.com/projectdiscovery/nuclei/v3/cmd/nuclei"

    # Update Nuclei templates
    if command -v nuclei &>/dev/null; then
        nuclei -update-templates -silent >> "$LOGFILE" 2>&1 && ok "Nuclei templates updated"
    fi

    # dalfox (XSS scanner — Go)
    go_install "github.com/hahwul/dalfox/v2"

    # feroxbuster (Rust-based dir buster — prebuilt binary; cargo install is too slow/fragile)
    # Installed only from a pinned version whose archive matches a pinned SHA-256.
    if ! command -v feroxbuster &>/dev/null && release_prereqs feroxbuster; then
        local ferox_arch="x86_64"
        [[ "$REL_ARCH" == arm64 ]] && ferox_arch="aarch64"
        install_release_member feroxbuster \
            "https://github.com/epi052/feroxbuster/releases/download/${REL_VER}/${ferox_arch}-linux-feroxbuster.zip" \
            "$REL_ARCH" feroxbuster /usr/local/bin
    fi

    # Python web tools (sqlmap/wfuzz already installed via pkg_install above)
    pip_install arjun uro

    # WhatWeb — not a RubyGems package; clone and symlink the script
    git_clone_tool "WhatWeb" "https://github.com/urbanadventurer/WhatWeb.git"
    if [[ "$GIT_TOOL_READY" == 1 ]]; then
        if command -v bundle &>/dev/null; then
            bundle install --gemfile="$INSTALL_DIR/WhatWeb/Gemfile" --quiet >> "$LOGFILE" 2>&1 \
                || { warn "WhatWeb dependencies failed"; FAILED_TOOLS+=("WhatWeb"); }
        else
            MANUAL_TOOLS+=("WhatWeb dependencies (install Bundler and run bundle install in $INSTALL_DIR/WhatWeb)")
        fi
        make_symlink "whatweb" "$INSTALL_DIR/WhatWeb/whatweb"
    fi

    # The intended AutoRecon is distributed from its upstream Git source or by
    # Kali; the similarly named PyPI project has no usable release artifacts.
    if ! command -v autorecon &>/dev/null; then
        if [[ "$PKG_MGR" == apt ]]; then
            pkg_install autorecon
        fi
        if ! command -v autorecon &>/dev/null; then
            MANUAL_TOOLS+=("AutoRecon (Kali: apt install autorecon; other systems: https://github.com/AutoRecon/AutoRecon)")
        fi
    fi

    ok "Web application security tools installed"
}

# ── 5. Exploitation Frameworks ────────────────────────────────────────────────
install_exploit() {
    section "Exploitation Frameworks & Tools"

    case "$PKG_MGR" in
        apt)
            pkg_install metasploit-framework exploitdb \
                        python3-impacket python3-pwntools
            ;;
        pacman)
            pkg_install metasploit exploitdb python-pwntools ;;
        dnf)
            : # Metasploit not in default dnf repos
            ;;
    esac

    # Metasploit installer (universal fallback). The downloaded script is executed
    # only if its content matches a pinned SHA-256; otherwise set it up manually.
    # The URL is pinned to a commit (dl:msfinstall:commit) so the hash cannot drift
    # with upstream's master branch.
    if ! command -v msfconsole &>/dev/null && release_prereqs msfinstall any; then
        local msf_dir
        safe_mktemp_dir msf_dir
        info "Installing Metasploit Framework via the Rapid7 installer (pinned SHA-256 required)…"
        if fetch_pinned msfinstall any \
            "https://raw.githubusercontent.com/rapid7/metasploit-omnibus/${REL_VER}/config/templates/metasploit-framework-wrappers/msfupdate.erb" \
            "$msf_dir/msfinstall"; then
            chmod 700 "$msf_dir/msfinstall"
            if "$msf_dir/msfinstall" >> "$LOGFILE" 2>&1; then
                ok "Metasploit installed"
            else
                warn "Metasploit install failed — install manually from https://metasploit.com"
                FAILED_TOOLS+=("msfinstall")
            fi
        else
            MANUAL_TOOLS+=("metasploit-framework (use your distro package, or pin the installer SHA-256: dl:msfinstall:sha256:any)")
        fi
    elif command -v msfconsole &>/dev/null; then
        ok "Metasploit already installed"
    else
        MANUAL_TOOLS+=("metasploit-framework (use your distro package, or pin dl:msfinstall:commit and :sha256:any)")
    fi

    # pwntools — unicorn dep requires cmake to build; skip pip if already installed by pkg manager
    if ! python3 -c "import pwn" &>/dev/null 2>&1; then
        pkg_install cmake
        pip_install pwntools
    else
        ok "pwntools already installed"
    fi

    # Impacket (Python)
    pip_install impacket

    # PayloadsAllTheThings (reference repo)
    git_clone_tool "PayloadsAllTheThings" \
        "https://github.com/swisskyrepo/PayloadsAllTheThings.git"

    # SecLists (wordlists)
    if [[ ! -d /usr/share/seclists ]] && [[ ! -d "$INSTALL_DIR/SecLists" ]]; then
        git_clone_tool "SecLists" "https://github.com/danielmiessler/SecLists.git"
        if [[ "$GIT_TOOL_READY" == 1 ]]; then
            ln -sf "$INSTALL_DIR/SecLists" /usr/share/seclists && ok "SecLists linked to /usr/share/seclists"
        fi
    else
        ok "SecLists already present"
    fi

    # PEASS-ng (LinPEAS / WinPEAS)
    git_clone_tool "PEASS-ng" "https://github.com/peass-ng/PEASS-ng.git"

    # BloodHound
    case "$PKG_MGR" in
        apt)    pkg_install bloodhound ;;
        pacman) pkg_install bloodhound ;;
        *) warn "BloodHound not auto-installed on this distro — see https://github.com/SpecterOps/BloodHound (BloodHound CE)" ;;
    esac

    # Empire — requires Docker; clone repo for reference, manual setup required
    git_clone_tool "Empire" "https://github.com/BC-SECURITY/Empire.git"
    if [[ "$GIT_TOOL_READY" == 1 ]]; then
        info "Empire cloned → start with: cd $INSTALL_DIR/Empire && docker compose up -d"
        MANUAL_TOOLS+=("Empire (Docker: cd $INSTALL_DIR/Empire && docker compose up -d)")
    fi

    # PowerSploit (reference; upstream repository is archived, last push 2020)
    git_clone_tool "PowerSploit" "https://github.com/PowerShellMafia/PowerSploit.git"

    # Nishang (reference)
    git_clone_tool "Nishang" "https://github.com/samratashok/nishang.git"

    # ExploitDB searchsploit
    if ! command -v searchsploit &>/dev/null; then
        git_clone_tool "exploitdb" "https://gitlab.com/exploit-database/exploitdb.git"
        if [[ "$GIT_TOOL_READY" == 1 ]]; then
            make_symlink "searchsploit" "$INSTALL_DIR/exploitdb/searchsploit"
        fi
    fi

    ok "Exploitation frameworks installed"
}

# ── 6. Password & Credential Tools ───────────────────────────────────────────
install_password() {
    section "Password & Credential Tools"

    case "$PKG_MGR" in
        apt)    pkg_install john hydra hashcat medusa crunch \
                            wordlists cewl ;;
        pacman) pkg_install john hydra hashcat medusa crunch cewl ;;
        dnf)    pkg_install john hydra hashcat ;;
    esac

    # Rockyou wordlist
    if [[ ! -f /usr/share/wordlists/rockyou.txt ]] && \
       [[ ! -f /usr/share/wordlists/rockyou.txt.gz ]]; then
        info "Installing rockyou.txt (requires a pinned SHA-256)…"
        fetch_rockyou
    else
        ok "rockyou.txt already present"
    fi

    # Mentalist (Python/GUI wordlist generator — requires wxPython system package)
    case "$PKG_MGR" in
        apt)    pkg_install python3-wxgtk4.0 ;;
        pacman) pkg_install python-wxpython ;;
        *) ;;
    esac
    git_clone_tool "mentalist" "https://github.com/sc0tfree/mentalist.git"
    if [[ "$GIT_TOOL_READY" == 1 ]]; then
        "$INSTALL_DIR/venv/bin/python" -m pip install -q "$INSTALL_DIR/mentalist" >> "$LOGFILE" 2>&1 \
            || { warn "Mentalist install failed"; FAILED_TOOLS+=("mentalist"); }
    fi

    # Sprayhound / kerbrute
    go_install "github.com/ropnop/kerbrute"

    # Default credential scanner
    pip_install defaultcreds-cheat-sheet

    ok "Password & credential tools installed"
}

# ── 7. Wireless Tools ─────────────────────────────────────────────────────────
install_wireless() {
    section "Wireless & RF Tools"

    case "$PKG_MGR" in
        apt)
            pkg_install aircrack-ng kismet wifite reaver bully \
                        hostapd dnsmasq wireless-tools iw rfkill \
                        hackrf rtl-sdr gqrx-sdr gnuradio libhackrf-dev \
                        ubertooth mdk4
            ;;
        pacman)
            pkg_install aircrack-ng kismet wifite reaver hostapd \
                        dnsmasq wireless_tools iw rfkill hackrf \
                        rtl-sdr gqrx gnuradio ubertooth mdk4
            ;;
        dnf)
            pkg_install aircrack-ng kismet hostapd dnsmasq \
                        wireless-tools iw rfkill
            ;;
    esac

    # Wifite2
    git_clone_tool "wifite2" "https://github.com/derv82/wifite2.git"
    if [[ "$GIT_TOOL_READY" == 1 ]]; then
        make_python_launcher "wifite2" "$INSTALL_DIR/wifite2/Wifite.py"
    fi

    # hcxtools / hcxdumptool (for PMKID attacks)
    if [[ "$PKG_MGR" == "apt" ]]; then
        pkg_install hcxtools hcxdumptool
    else
        git_clone_tool "hcxtools" "https://github.com/ZerBea/hcxtools.git"
        if [[ "$GIT_TOOL_READY" == 1 ]]; then
            (cd "$INSTALL_DIR/hcxtools" && make -j"$(nproc)" install >> "$LOGFILE" 2>&1) \
                || { warn "hcxtools build failed"; FAILED_TOOLS+=("hcxtools"); }
        fi
    fi

    # Bettercap (already in network, but re-confirm)
    command -v bettercap &>/dev/null && ok "bettercap available for wireless MITM" || true

    # gr-osmosdr (SDR GNU Radio)
    case "$PKG_MGR" in
        apt)    pkg_install gr-osmosdr ;;
        pacman) pkg_install gnuradio-osmosdr ;;
        *) ;;
    esac

    ok "Wireless tools installed"
}

# ── 8. Forensics & Reverse Engineering ───────────────────────────────────────
install_forensics() {
    section "Forensics, Reverse Engineering & Analysis"

    case "$PKG_MGR" in
        apt)
            pkg_install autopsy sleuthkit binwalk foremost \
                        binutils file libimage-exiftool-perl testdisk \
                        radare2 gdb ltrace strace \
                        hexedit xxd \
                        apktool yara scalpel
            ;;
        pacman)
            pkg_install autopsy sleuthkit volatility3 binwalk foremost \
                        binutils perl-image-exiftool testdisk radare2 gdb ltrace strace \
                        pwndbg ghidra android-apktool yara
            ;;
        dnf)
            pkg_install sleuthkit binwalk foremost file exiftool \
                        radare2 gdb ltrace strace yara
            ;;
    esac

    # jadx — not in standard apt repos; pinned release zip, verified before extraction
    if ! command -v jadx &>/dev/null && release_prereqs jadx any; then
        if [[ -e /opt/jadx ]]; then
            warn "/opt/jadx already exists; not overwriting it"
        else
            local jd
            safe_mktemp_dir jd
            if fetch_pinned jadx any \
                "https://github.com/skylot/jadx/releases/download/${REL_VER}/jadx-${REL_VER#v}.zip" "$jd/jadx.zip" \
                && mkdir "$jd/x" && safe_extract_all "$jd/jadx.zip" "$jd/x" \
                && mv "$jd/x" /opt/jadx \
                && ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx; then
                ok "jadx installed"
            else
                warn "jadx installation failed"; FAILED_TOOLS+=("jadx")
            fi
        fi
    fi

    # dex2jar — pinned release zip, verified before extraction
    if ! command -v d2j-dex2jar.sh &>/dev/null && release_prereqs dex2jar any; then
        if [[ -e "/opt/dex-tools-${REL_VER}" ]]; then
            warn "/opt/dex-tools-${REL_VER} already exists; not overwriting it"
        else
            local dj
            safe_mktemp_dir dj
            if fetch_pinned dex2jar any \
                "https://github.com/pxb1988/dex2jar/releases/download/${REL_VER}/dex-tools-${REL_VER}.zip" "$dj/d2j.zip" \
                && mkdir "$dj/x" && safe_extract_all "$dj/d2j.zip" "$dj/x" \
                && [[ -d "$dj/x/dex-tools-${REL_VER}" ]] \
                && mv "$dj/x/dex-tools-${REL_VER}" "/opt/dex-tools-${REL_VER}" \
                && ln -sf "/opt/dex-tools-${REL_VER}/d2j-dex2jar.sh" /usr/local/bin/d2j-dex2jar.sh \
                && chmod +x "/opt/dex-tools-${REL_VER}"/*.sh; then
                ok "dex2jar installed"
            else
                warn "dex2jar installation failed"; FAILED_TOOLS+=("dex2jar")
            fi
        fi
    fi

    # apktool — fallback for non-Kali apt systems; pinned jar verified before install
    if ! command -v apktool &>/dev/null && release_prereqs apktool any; then
        local ak
        safe_mktemp_dir ak
        if fetch_pinned apktool any \
            "https://github.com/iBotPeaches/Apktool/releases/download/v${REL_VER#v}/apktool_${REL_VER#v}.jar" "$ak/apktool.jar" \
            && install -m 0644 "$ak/apktool.jar" /usr/local/bin/apktool.jar \
            && printf '#!/bin/sh\nexec java -jar /usr/local/bin/apktool.jar "$@"\n' > /usr/local/bin/apktool \
            && chmod 755 /usr/local/bin/apktool; then
            ok "apktool installed"
        else
            warn "apktool installation failed"; FAILED_TOOLS+=("apktool")
        fi
    fi

    # Volatility 3 — isolated venv avoids Python 3.14 dep conflicts
    # Check venv binary directly; command -v vol3 may be a stale symlink from a prior broken run
    if [[ ! -x /opt/volatility3-env/bin/vol3 ]]; then
        if resolve_pip volatility3; then
            python3 -m venv --clear /opt/volatility3-env >> "$LOGFILE" 2>&1 \
                && /opt/volatility3-env/bin/pip install -q "$PIP_SPEC" >> "$LOGFILE" 2>&1 \
                && ln -sf /opt/volatility3-env/bin/vol3 /usr/local/bin/vol3 \
                && ok "Volatility3 installed" || { warn "Volatility3 install failed"; FAILED_TOOLS+=("volatility3"); }
        fi
    fi

    # pwndbg — GDB plugin; requires GDB with Python support and manual gdbinit config
    if ! dpkg -l pwndbg 2>/dev/null | grep -q '^ii' && ! pacman -Q pwndbg &>/dev/null 2>&1; then
        MANUAL_TOOLS+=("pwndbg (see https://github.com/pwndbg/pwndbg#installation)")
    fi

    # Ghidra (if not installed via package manager). The archive is verified against
    # a pinned SHA-256 (dl:ghidra:sha256:any) before it is extracted.
    if ! command -v ghidra &>/dev/null && [[ ! -d /opt/ghidra ]]; then
        info "Installing Ghidra (pinned SHA-256 required)…"
        local GHIDRA_VER="12.2" gh
        local GHIDRA_URL="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VER}_build/ghidra_${GHIDRA_VER}_PUBLIC_20261016.zip"
        safe_mktemp_dir gh
        if fetch_pinned ghidra any "$GHIDRA_URL" "$gh/ghidra.zip" \
            && mkdir "$gh/x" && safe_extract_all "$gh/ghidra.zip" "$gh/x" \
            && [[ -d "$gh/x/ghidra_${GHIDRA_VER}_PUBLIC" ]] \
            && mv "$gh/x/ghidra_${GHIDRA_VER}_PUBLIC" /opt/ghidra \
            && ln -sf /opt/ghidra/ghidraRun /usr/local/bin/ghidra; then
            ok "Ghidra installed to /opt/ghidra"
            local java_major=0
            if command -v javac &>/dev/null; then
                java_major="$(javac -version 2>&1 | awk '{print $2}' | sed -E 's/^1\.([0-9]+).*/\1/; s/^([0-9]+).*/\1/')"
            fi
            if [[ ! "$java_major" =~ ^[0-9]+$ ]] || (( java_major < 25 )); then
                warn "Ghidra 12.2 requires a 64-bit JDK 25; install a supported JDK before launching it"
                MANUAL_TOOLS+=("Ghidra Java runtime (JDK 25): https://adoptium.net/installation/linux/")
            fi
        else
            warn "Ghidra not installed — pin its SHA-256 or install manually from https://ghidra-sre.org"
            MANUAL_TOOLS+=("ghidra (https://ghidra-sre.org, or pin dl:ghidra:sha256:any)")
        fi
    else
        ok "Ghidra already installed"
    fi

    # radare2 (from source if package old)
    if ! command -v r2 &>/dev/null; then
        git_clone_tool "radare2" "https://github.com/radareorg/radare2.git"
        if [[ "$GIT_TOOL_READY" == 1 ]]; then
            bash "$INSTALL_DIR/radare2/sys/install.sh" >> "$LOGFILE" 2>&1 \
                && ok "radare2 built from source" \
                || { warn "radare2 build failed"; FAILED_TOOLS+=("radare2"); }
        fi
    fi

    # Python forensics (unicorn requires cmake; pwntools already installed in exploit section)
    pip_install oletools pefile capstone unicorn ropper r2pipe

    # YARA rules
    git_clone_tool "yara-rules" "https://github.com/Yara-Rules/rules.git"

    ok "Forensics & RE tools installed"
}

# ── 9. Defense / Monitoring / IDS ─────────────────────────────────────────────
install_defense() {
    section "Defense, IDS/IPS & Monitoring Tools"

    case "$PKG_MGR" in
        apt)
            pkg_install snort suricata fail2ban \
                        auditd aide rkhunter chkrootkit lynis \
                        clamav clamav-daemon \
                        logwatch logcheck rsyslog
            # ufw declares Breaks: iptables-persistent, so installing one removes the other.
            # Keep whichever firewall is already there; default to ufw.
            if dpkg-query -W -f='${Status}' iptables-persistent 2>/dev/null | grep -q "install ok installed"; then
                warn "  iptables-persistent present — not installing ufw, which would remove it"
                SKIPPED_TOOLS+=("ufw (iptables-persistent already installed)")
            else
                pkg_install ufw
                SKIPPED_TOOLS+=("iptables-persistent (conflicts with ufw)")
            fi
            ;;
        pacman)
            pkg_install snort suricata fail2ban \
                        audit aide rkhunter lynis \
                        clamav ufw iptables
            ;;
        dnf)
            pkg_install snort suricata fail2ban audit \
                        aide rkhunter lynis clamav clamav-update \
                        firewalld
            ;;
    esac

    # Zeek — not installed by this script; listed for manual setup if absent
    if ! command -v zeek &>/dev/null; then
        MANUAL_TOOLS+=("zeek (see https://zeek.org/get-zeek/)")
    fi

    # OSSEC-HIDS — interactive installer; manual setup required
    if ! command -v ossec-control &>/dev/null; then
        info "OSSEC-HIDS requires interactive setup — see https://www.ossec.net/docs/docs/manual/installation/"
        MANUAL_TOOLS+=("ossec-hids (interactive: https://www.ossec.net/docs/docs/manual/installation/)")
    fi

    # Wazuh agent (requires a Wazuh manager — provide guided install)
    if ! command -v wazuh-agent &>/dev/null; then
        if [[ "$PKG_MGR" == "apt" ]]; then
            # Trust the repository key only if it matches a pinned SHA-256.
            local wz
            safe_mktemp_dir wz
            if fetch_pinned wazuh-gpg-key any "https://packages.wazuh.com/key/GPG-KEY-WAZUH" "$wz/GPG-KEY-WAZUH" \
               && gpg --dearmor -o /usr/share/keyrings/wazuh.gpg "$wz/GPG-KEY-WAZUH" >> "$LOGFILE" 2>&1; then
                echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
                    > /etc/apt/sources.list.d/wazuh.list
                apt-get update -qq >> "$LOGFILE" 2>&1 || warn "apt update failed after adding the Wazuh repository"
                WAZUH_MANAGER="127.0.0.1" pkg_install wazuh-agent
            else
                MANUAL_TOOLS+=("wazuh-agent (repository key not verified; pin dl:wazuh-gpg-key:sha256:any or follow https://documentation.wazuh.com/current/installation-guide/)")
            fi
        else
            info "Wazuh agent — install manually from https://documentation.wazuh.com/current/installation-guide/"
            MANUAL_TOOLS+=("wazuh-agent (manual: https://documentation.wazuh.com/current/installation-guide/)")
        fi
    fi

    # Update ClamAV signatures
    if command -v freshclam &>/dev/null; then
        freshclam --quiet >> "$LOGFILE" 2>&1 && ok "ClamAV signatures updated" || true
    fi

    # Lynis
    if ! command -v lynis &>/dev/null; then
        git_clone_tool "lynis" "https://github.com/CISOfy/lynis.git"
        if [[ "$GIT_TOOL_READY" == 1 ]]; then
            make_symlink "lynis" "$INSTALL_DIR/lynis/lynis"
        fi
    fi

    ok "Defense & monitoring tools installed"
}

# ── 10. Hardware / Embedded / RF ─────────────────────────────────────────────
install_hardware() {
    section "Hardware, Embedded & RF Tools"

    case "$PKG_MGR" in
        apt)
            pkg_install openocd flashrom avrdude \
                        python3-serial minicom picocom screen \
                        hackrf rtl-sdr librtlsdr-dev \
                        gqrx-sdr gr-osmosdr \
                        bluetooth bluez bluez-tools \
                        libusb-dev libusb-1.0-0-dev
            ;;
        pacman)
            pkg_install openocd flashrom avrdude \
                        python-pyserial minicom picocom \
                        hackrf rtl-sdr bluez bluez-utils libusb
            ;;
        dnf)
            pkg_install openocd flashrom avrdude minicom \
                        bluez libusb-devel
            ;;
    esac

    # ChipWhisperer — dedicated venv keeps its dependencies (numpy>=2.0.0 at the pinned
    # commit's pyproject.toml) separate from the shared tool venv
    git_clone_tool "chipwhisperer" "https://github.com/newaetech/chipwhisperer.git"
    if [[ "$GIT_TOOL_READY" == 1 ]]; then
        python3 -m venv /opt/chipwhisperer-env >> "$LOGFILE" 2>&1 \
            && /opt/chipwhisperer-env/bin/pip install -q -e "$INSTALL_DIR/chipwhisperer/" >> "$LOGFILE" 2>&1 \
            && ok "ChipWhisperer installed in /opt/chipwhisperer-env (use: /opt/chipwhisperer-env/bin/python)" \
            || { warn "ChipWhisperer install failed"; FAILED_TOOLS+=("chipwhisperer"); }
    else
        warn "ChipWhisperer checkout was not verified; skipping its install"
    fi

    # Bus Pirate scripts / pyserial tools
    pip_install pyserial bitstring

    # Scapy (packet crafting)
    pip_install scapy

    # Bleak for BLE (bluepy is abandoned and breaks on Python 3.12+)
    pip_install bleak

    ok "Hardware & RF tools installed"
}

# ── 11. Wordlists & Resources ─────────────────────────────────────────────────
install_wordlists() {
    section "Wordlists & Reference Data"

    mkdir -p /usr/share/wordlists

    # RockYou (already handled in password section, but idempotent)
    [[ -f /usr/share/wordlists/rockyou.txt ]] || fetch_rockyou

    # SecLists (large — already handled in exploit section)
    [[ ! -d /usr/share/seclists ]] && [[ ! -d "$INSTALL_DIR/SecLists" ]] && {
        git_clone_tool "SecLists" "https://github.com/danielmiessler/SecLists.git"
        if [[ "$GIT_TOOL_READY" == 1 ]]; then
            ln -sf "$INSTALL_DIR/SecLists" /usr/share/seclists
        fi
    }

    # FuzzDB
    git_clone_tool "fuzzdb" "https://github.com/fuzzdb-project/fuzzdb.git"

    # Assetnote wordlists (small index subset)
    git_clone_tool "commonspeak2-wordlists" \
        "https://github.com/assetnote/commonspeak2-wordlists.git"

    ok "Wordlists installed"
}

# ── 12. PNWC Custom Scripts ───────────────────────────────────────────────────
install_pnwc_scripts() {
    section "PNWC Custom Scripts & Tools"

    # Clone the master guide itself
    git_clone_tool "ULTIMATE-CYBERSECURITY-MASTER-GUIDE" \
        "https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE.git"

    if [[ "$GIT_TOOL_READY" == 1 ]]; then
        ok "PNWC master guide cloned to $INSTALL_DIR/ULTIMATE-CYBERSECURITY-MASTER-GUIDE"
        info "Playbooks: $INSTALL_DIR/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/PlayBooks/"
        info "Scripts:   $INSTALL_DIR/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/Scripts/"
        info "Checklists:$INSTALL_DIR/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/Checklists/"
    else
        MANUAL_TOOLS+=("PNWC master guide (review and add git:ULTIMATE-CYBERSECURITY-MASTER-GUIDE, or use this existing repository checkout)")
    fi
}

# =============================================================================
#  FINAL REPORT
# =============================================================================
print_summary() {
    echo ""
    if [[ ${#FAILED_TOOLS[@]} -gt 0 ]]; then
        echo -e "${BOLD}${RED}══════════════════════════════════════════════════${RESET}"
        echo -e "${BOLD}${RED}  INSTALLATION FINISHED WITH ${#FAILED_TOOLS[@]} FAILURE(S)${RESET}"
        echo -e "${BOLD}${RED}══════════════════════════════════════════════════${RESET}"
    else
        echo -e "${BOLD}${GREEN}══════════════════════════════════════════════════${RESET}"
        echo -e "${BOLD}${GREEN}  INSTALLATION FINISHED — PNWC MASTER GUIDE TOOLS${RESET}"
        echo -e "${BOLD}${GREEN}══════════════════════════════════════════════════${RESET}"
    fi
    echo ""
    echo -e "  Tool install dir: ${CYAN}$INSTALL_DIR${RESET}"
    echo -e "  Full log:         ${CYAN}$LOGFILE${RESET}"
    echo ""

    if [[ ${#FAILED_TOOLS[@]} -gt 0 ]]; then
        echo -e "${RED}  Failed installs (${#FAILED_TOOLS[@]}):${RESET}"
        for t in "${FAILED_TOOLS[@]}"; do
            echo -e "    ${RED}✗${RESET} $t"
        done
        echo ""
    fi

    if [[ ${#SKIPPED_TOOLS[@]} -gt 0 ]]; then
        echo -e "${YELLOW}  Skipped: not in repos, no pin, or unsupported (${#SKIPPED_TOOLS[@]}):${RESET}"
        for t in "${SKIPPED_TOOLS[@]}"; do
            echo -e "    ${YELLOW}→${RESET} $t"
        done
        echo ""
    fi

    if [[ ${#MANUAL_TOOLS[@]} -gt 0 ]]; then
        echo -e "${CYAN}  Requires manual setup (${#MANUAL_TOOLS[@]}):${RESET}"
        for t in "${MANUAL_TOOLS[@]}"; do
            echo -e "    ${CYAN}ℹ${RESET} $t"
        done
        echo ""
    fi

    echo -e "${CYAN}  Quick starts:${RESET}"
    echo -e "    msfconsole                   # Metasploit Framework"
    echo -e "    nmap -sV -sC <target>        # Network scan"
    echo -e "    nuclei -u <target>           # Vuln scan"
    echo -e "    gobuster dir -u <url> -w ... # Web enumeration"
    echo -e "    aircrack-ng --help           # WiFi auditing"
    echo -e "    vol3 -f <dump> ...           # Memory forensics"
    echo -e "    lynis audit system           # Hardening audit"
    echo ""
    echo -e "${YELLOW}  ⚠  LEGAL: Only use these tools on systems you own${RESET}"
    echo -e "${YELLOW}     or have WRITTEN authorization to test.${RESET}"
    echo -e "${YELLOW}     Unauthorized activity may violate law depending on the conduct, authorization, and jurisdiction.${RESET}"
    echo ""
}

# =============================================================================
#  ENTRYPOINT
# =============================================================================
main() {
    # Parse args (options may appear in any order; at most one category)
    MODE="all"
    local arg mode_set=0
    for arg in "$@"; do
        case "$arg" in
            --help|-h)        usage ;;
            --allow-unpinned) export PNWC_ALLOW_UNPINNED=1 ;;
            --print-pins)     PRINT_PINS=1 ;;
            --*)
                if (( mode_set )); then
                    error "Only one category may be selected (got '$arg' after '--$MODE')"
                    usage 2
                fi
                MODE="${arg#--}"; mode_set=1
                ;;
            *) error "Unknown argument: $arg"; usage 2 ;;
        esac
    done

    case "$MODE" in
        all|recon|web|network|exploit|password|wireless|forensics|defense|hardware|wordlists|pnwc|dev) ;;
        *) error "Unknown option: --$MODE"; usage 2 ;;
    esac

    banner
    check_root
    trap safe_cleanup EXIT

    if [[ -e "$PINS_FILE" ]] && ! trusted_file "$PINS_FILE"; then
        error "$PINS_FILE is a symlink or writable by others; refusing to use it"
        return 1
    fi
    [[ -e "$PINS_FILE" ]] || warn "No pins file at $PINS_FILE — every pin-dependent item will be skipped"
    if safe_allow_unpinned; then
        warn "LAB-ONLY MODE: unpinned pip/go/git/gem sources are allowed. Do not use this on production machines."
    fi

    # Init log (private)
    ( umask 077; touch "$LOGFILE" )
    info "Log file: $LOGFILE"
    info "Mode: $MODE"

    detect_distro
    setup_extra_repos
    setup_dirs

    pkg_update || return 1

    case "$MODE" in
        all)
            install_dev
            install_recon
            install_network
            install_web
            install_exploit
            install_password
            install_wireless
            install_forensics
            install_defense
            install_hardware
            install_wordlists
            install_pnwc_scripts
            ;;
        recon)     install_dev; install_recon ;;
        web)       install_dev; install_web ;;
        network)   install_dev; install_network ;;
        exploit)   install_dev; install_exploit ;;
        password)  install_dev; install_password ;;
        wireless)  install_dev; install_wireless ;;
        forensics) install_dev; install_forensics ;;
        defense)   install_dev; install_defense ;;
        hardware)  install_dev; install_hardware ;;
        wordlists) install_dev; install_wordlists ;;
        pnwc)      install_dev; install_pnwc_scripts ;;
        dev)       install_dev ;;
        *)
            error "Unknown option: $MODE"
            usage
            ;;
    esac

    print_summary
    (( PRINT_PINS )) && print_proposed_pins
    # A run that had failures must not look successful to callers or CI.
    (( ${#FAILED_TOOLS[@]} == 0 ))
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
