#!/bin/sh
# This script installs AnythingLLMDesktop on Linux.
# It does not generate AppArmor policy. Any policy for the AppImage must be
# reviewed for the installed app and distribution before it is loaded.
#
# Current vendor engine selection reviewed 2026-11-30. See the Linux installer
# notes in AI/AnythingLLM/README.md for checksum overrides and optional engines.
set -eu

status() { echo "$*" >&2; }
error() { echo "ERROR $*"; exit 1; }
warning() { echo "WARNING: $*" >&2; }

usage() {
    cat <<'EOF'
Usage: sh installer.sh [--skip-engines] [--help]

Installs AnythingLLM Desktop for the current Linux user (x86_64 or arm64).
The AppImage is verified against the official GitHub release checksum.
Set ANYTHING_LLM_INSTALL_DIR to change its destination (default: $HOME).
Set ANYTHINGLLM_APPIMAGE_SHA256 to supply an independently verified digest.
Optional engines require their own verified digests; see AI/AnythingLLM/README.md.
--skip-engines leaves all existing local-model engines unchanged.
EOF
}

# Do not create a profile that claims to confine the AppImage while using
# flags=(unconfined). A real least-privilege profile needs application-specific
# review and testing; this installer leaves AppArmor policy to the operator.
check_to_create_apparmor_profile() {
    if [ -f /sys/kernel/security/apparmor/profiles ]; then
        status "AppArmor is enabled. This installer creates no profile and leaves any"
        status "existing profile unchanged; it does not claim confinement or disable the"
        status "AppImage SUID sandbox."
        status "If startup fails, follow current AnythingLLM and distribution guidance"
        status "and review any proposed profile before loading it."
    else
        status "AppArmor was not detected; no AppArmor profile was created."
    fi
}

desktop_exec_path() {
    # Desktop Entry unescapes string values before parsing the quoted Exec path.
    printf '"'
    printf '%s' "$1" | sed 's/\\/\\\\\\\\/g; s/["`$]/\\\\&/g; s/%/%%/g'
    printf '"'
}

check_or_create_desktop_profile() {
    desktop_file="$HOME/.local/share/applications/anythingllmdesktop.desktop"
    if [ -L "$desktop_file" ]; then
        warning "Desktop launcher is a symlink; leaving it unchanged."
        return 0
    fi
    if [ -f "$desktop_file" ] && ! grep -qx 'X-PNWC-Installer=true' "$desktop_file"; then
        status "Existing custom desktop launcher preserved; update its Exec path if you moved the AppImage."
        return 0
    fi
    case "$INSTALL_DIR$HOME" in
        *'
'*) warning "Cannot create a desktop launcher for a path containing a newline."; return 0 ;;
    esac
        status "Creating or updating installer-managed desktop launcher..."

        # Default Exec command
        EXEC_CMD=$(desktop_exec_path "$INSTALL_DIR/AnythingLLMDesktop.AppImage")

        # Check for Wayland + KDE specifically
        # We check XDG_SESSION_TYPE for "wayland"
        # We check XDG_CURRENT_DESKTOP for "KDE" (handles "KDE", "KDE-Plasma", etc)
        # We use ':-' to safely handle unbound variables in 'set -u' mode
        if [ "${XDG_SESSION_TYPE:-}" = "wayland" ]; then
            case "${XDG_CURRENT_DESKTOP:-}" in
                *"KDE"*)
                    status "Detected KDE Plasma on Wayland. Adding specific flags for IME support."
                    EXEC_CMD="$EXEC_CMD --enable-features=UseOzonePlatform --ozone-platform=wayland --enable-wayland-ime"
                    ;;
            esac
        fi

        icon_path=$(printf '%s' "$HOME/.config/anythingllm-desktop/storage/icon.png" | sed 's/\\/\\\\/g')
        DESKTOP_CONTENT=$(cat <<EOF
[Desktop Entry]
StartupWMClass=anythingllm-desktop
Type=Application
Name=AnythingLLM Desktop
Exec=$EXEC_CMD
Icon=$icon_path
Categories=Utility;
X-PNWC-Installer=true
EOF
)
        mkdir -p "$HOME/.local/share/applications"
        printf '%s\n' "$DESKTOP_CONTENT" > "$desktop_file"
        status "Desktop profile created!"
}

# Validate the entire digest, not a prefix from an error page or empty metadata.
valid_sha256() {
    case "$1" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
    [ "${#1}" -eq 64 ]
}

# The artifact comes from the vendor CDN; its checksum comes from the official
# GitHub release, independently of that CDN. Fail closed if a release rollout
# temporarily leaves these two copies out of sync. Explicit digests take priority.
fetch_appimage_sha256() (
    checksum=$(curl --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' \
        "https://github.com/Mintplex-Labs/anything-llm/releases/latest/download/${APPIMAGE_NAME}.sha256") || exit 1
    printf '%s\n' "$checksum" | awk -v name="$APPIMAGE_NAME" '
        NF { count++; hash=$1; file=$2; fields=NF }
        END {
            sub(/^\*/, "", file)
            if (count == 1 && length(hash) == 64 && hash !~ /[^0-9a-fA-F]/ &&
                (fields == 1 || (fields == 2 && file == name))) print tolower(hash)
            else exit 1
        }'
)

# Compare against a digest from trusted publisher metadata before publication.
# The optional custom engine archives currently have no independently published
# manifests; they require explicit matching ANYTHINGLLM_*_SHA256 values.
verify_vendor_sha256() {
    expected=$1
    artifact=$2
    label=$3
    case "$expected" in
        ''|*[!0-9a-fA-F]*)
            warning "$label SHA-256 is missing or malformed."
            warning "Set the corresponding ANYTHINGLLM_*_SHA256 variable from official vendor release metadata."
            return 1
            ;;
    esac
    [ "${#expected}" -eq 64 ] || {
        warning "$label SHA-256 must contain exactly 64 hexadecimal characters."
        return 1
    }
    command -v sha256sum >/dev/null 2>&1 || {
        warning "sha256sum is required to verify $label."
        return 1
    }
    actual=$(sha256sum "$artifact" | awk '{print $1}' | tr '[:upper:]' '[:lower:]') || return 1
    expected=$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')
    if [ "$actual" != "$expected" ]; then
        warning "$label SHA-256 mismatch; refusing to install."
        return 1
    fi
    return 0
}

# Stage downloads next to the destination so the final rename stays on one filesystem.
download_appimage() (
    if [ -z "$APPIMAGE_SHA256" ]; then
        APPIMAGE_SHA256=$(fetch_appimage_sha256) || {
            warning "Could not obtain the official AppImage checksum; existing installation preserved."
            warning "Retry later or supply ANYTHINGLLM_APPIMAGE_SHA256 from official release metadata."
            exit 1
        }
    fi
    valid_sha256 "$APPIMAGE_SHA256" || {
        warning "AppImage SHA-256 must contain exactly 64 hexadecimal characters."
        exit 1
    }
    stage=$(mktemp "$INSTALL_DIR/.anythingllm.XXXXXXXX") || exit 1
    trap 'rm -f "$stage"' EXIT
    trap 'exit 1' HUP INT TERM
    curl --fail --show-error --location --progress-bar --proto '=https' --proto-redir '=https' -o "$stage" "$APPIMAGE_URL" || exit 1
    # ELF magic only identifies a file type; the vendor digest establishes the expected artifact.
    magic=$(od -An -tx1 -N4 "$stage" | tr -d ' \n')
    [ "$magic" = 7f454c46 ] || { warning "Download is not an ELF AppImage"; exit 1; }
    verify_vendor_sha256 "$APPIMAGE_SHA256" "$stage" "AnythingLLM AppImage" || exit 1
    chmod +x "$stage" || exit 1
    mv -f "$stage" "$INSTALL_DIR/$APPIMAGE_FILE"
)

install_ollama_engine() (
    command -v zstd >/dev/null 2>&1 || {
        warning "zstd is required for the optional engine; existing engine preserved."
        exit 1
    }
    case "${package_arch:-$arch}" in
        arm64|aarch64) archive=linux-arm64.tar.zst ;;
        x86_64|amd64) archive=linux-amd64.tar.zst ;;
        *) warning "Unsupported Linux architecture: ${package_arch:-$arch}; engine download skipped."; exit 1 ;;
    esac
    parent=$(dirname "$OLLAMA_ENGINE_DIR")
    mkdir -p "$parent" || exit 1
    stage=$(mktemp -d "$parent/.ollama-stage.XXXXXXXX") || exit 1
    backup=
    cleanup_engine() {
        # Restore the previous engine if publication was interrupted after moving it.
        if [ -n "$backup" ] && [ -d "$backup/engine" ]; then
            if [ ! -e "$OLLAMA_ENGINE_DIR" ]; then
                mv "$backup/engine" "$OLLAMA_ENGINE_DIR" || {
                    warning "Recovery required: previous engine is in $backup/engine"
                    return
                }
            fi
            rm -rf "$backup"
        elif [ -n "$backup" ]; then
            rmdir "$backup" 2>/dev/null || true
        fi
        rm -rf "$stage"
    }
    trap cleanup_engine EXIT
    trap 'exit 1' HUP INT TERM
    curl --fail --show-error --location --progress-bar -o "$stage/engine.tar.zst" \
        "https://cdn.anythingllm.com/support/ollama/$OLLAMA_VERSION/$archive" || exit 1
    verify_vendor_sha256 "$OLLAMA_SHA256" "$stage/engine.tar.zst" "Ollama engine archive" || exit 1
    mkdir "$stage/new" || exit 1
    tar --zstd -xf "$stage/engine.tar.zst" -C "$stage/new" || exit 1
    [ -s "$stage/new/bin/ollama" ] || { warning "Archive lacks engine binary"; exit 1; }
    mv "$stage/new/bin/ollama" "$stage/new/bin/llm" || exit 1
    chmod +x "$stage/new/bin/llm" || exit 1
    if ! command -v nvidia-smi >/dev/null 2>&1; then
        rm -rf "$stage/new/lib/ollama/cuda_v12" "$stage/new/lib/ollama/cuda_v13"
    fi
    printf '%s' "$OLLAMA_VERSION" > "$stage/new/.ollama-version" || exit 1
    if [ -e "$OLLAMA_ENGINE_DIR" ]; then
        backup=$(mktemp -d "$parent/.ollama-backup.XXXXXXXX") || exit 1
        mv "$OLLAMA_ENGINE_DIR" "$backup/engine" || exit 1
    fi
    mv "$stage/new" "$OLLAMA_ENGINE_DIR" || exit 1
    status "Ollama engine v$OLLAMA_VERSION installed successfully."
)

# Replace an engine only after the complete staged tree is verified and usable.
# A failed rename or interrupted publication retains the previous engine.
publish_engine() (
    new_tree=$1
    destination=$2
    backup=
    published=0
    cleanup_publication() {
        if [ -n "$backup" ] && [ -e "$backup/engine" ]; then
            if [ "$published" -eq 1 ]; then
                rm -rf "$backup"
            elif [ ! -e "$destination" ] && [ ! -L "$destination" ]; then
                mv "$backup/engine" "$destination" && rmdir "$backup" || \
                    warning "Recovery required: previous engine is in $backup/engine"
            else
                warning "Recovery required: previous engine is in $backup/engine"
            fi
        elif [ -n "$backup" ]; then
            rmdir "$backup" 2>/dev/null || true
        fi
    }
    trap cleanup_publication EXIT
    trap 'exit 1' HUP INT TERM
    if [ -e "$destination" ] || [ -L "$destination" ]; then
        backup=$(mktemp -d "$(dirname "$destination")/.engine-backup.XXXXXXXX") || exit 1
        mv "$destination" "$backup/engine" || exit 1
    fi
    mv "$new_tree" "$destination" || exit 1
    published=1
)

# Download and verify before unpacking. The archive is outside the extracted tree.
extract_verified_archive() (
    url=$1
    digest=$2
    destination=$3
    strip=$4
    valid_sha256 "$digest" || {
        warning "No valid publisher SHA-256 for $url; optional download skipped."
        exit 1
    }
    payload=$(mktemp "$(dirname "$destination")/.engine-download.XXXXXXXX") || exit 1
    trap 'rm -f "$payload"' EXIT
    trap 'exit 1' HUP INT TERM
    curl --fail --show-error --location --progress-bar --proto '=https' --proto-redir '=https' \
        -o "$payload" "$url" || exit 1
    verify_vendor_sha256 "$digest" "$payload" "Optional engine archive" || exit 1
    entries=$(tar -tzf "$payload") || exit 1
    if printf '%s\n' "$entries" | LC_ALL=C grep -Eq '(^/|(^|/)\.\.(/|$))'; then
        warning "Engine archive contains unsafe paths; existing engine preserved."
        exit 1
    fi
    mkdir -p "$destination" || exit 1
    tar -xzf "$payload" -C "$destination" --strip-components="$strip" || exit 1
)

install_verified_engine() (
    label=$1
    version=$2
    url=$3
    digest=$4
    destination=$5
    binary=$6
    marker=$7
    strip=$8
    extra_binary=${9:-}
    valid_sha256 "$digest" || {
        warning "$label skipped: supply its ANYTHINGLLM_*_SHA256 value from trusted publisher metadata."
        exit 1
    }
    parent=$(dirname "$destination")
    mkdir -p "$parent" || exit 1
    stage=$(mktemp -d "$parent/.engine-stage.XXXXXXXX") || exit 1
    trap 'rm -rf "$stage"' EXIT
    trap 'exit 1' HUP INT TERM
    extract_verified_archive "$url" "$digest" "$stage/new" "$strip" || exit 1
    [ -s "$stage/new/$binary" ] && [ ! -L "$stage/new/$binary" ] || {
        warning "$label archive lacks its executable; existing engine preserved."
        exit 1
    }
    chmod +x "$stage/new/$binary" || exit 1
    if [ -n "$extra_binary" ]; then
        [ -s "$stage/new/$extra_binary" ] && [ ! -L "$stage/new/$extra_binary" ] || {
            warning "$label archive lacks $extra_binary; existing engine preserved."
            exit 1
        }
        chmod +x "$stage/new/$extra_binary" || exit 1
    fi
    printf '%s' "$version" > "$stage/new/$marker" || exit 1
    publish_engine "$stage/new" "$destination" || exit 1
    status "$label $version installed successfully."
)

glibc_at_least() (
    have=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')
    [ -n "$have" ] && [ "$(printf '%s\n%s\n' "$1" "$have" | sort -V | head -n 1)" = "$1" ]
)

select_llamacpp_cuda() (
    command -v nvidia-smi >/dev/null 2>&1 || exit 0
    info=$(nvidia-smi --query-gpu=driver_version,compute_cap --format=csv,noheader 2>/dev/null | head -n 1)
    [ -n "$info" ] || exit 0
    driver=$(printf '%s' "${info%%,*}" | tr -d ' ' | cut -d. -f1)
    compute=$(printf '%s' "${info#*,}" | tr -d ' ')
    case "$driver" in ''|*[!0-9]*) exit 0 ;; esac
    [ "$(printf '7.5\n%s\n' "$compute" | sort -V | head -n 1)" = 7.5 ] || exit 0
    glibc_at_least 2.38 || exit 0
    if [ "$driver" -ge 580 ]; then
        printf '%s' cuda-13.4
    elif [ "$LLAMACPP_PLATFORM" = linux-x64 ] && [ "$driver" -ge 570 ]; then
        printf '%s' cuda-12.8
    fi
)

has_xdna2_npu() {
    for device in /sys/bus/pci/devices/*; do
        [ "$(cat "$device/vendor" 2>/dev/null)" = 0x1022 ] || continue
        [ "$(cat "$device/device" 2>/dev/null)" = 0x17f0 ] || continue
        [ "$(cat "$device/class" 2>/dev/null)" = 0x118000 ] || continue
        case "$(cat "$device/revision" 2>/dev/null)" in 0x10|0x11|0x20) return 0 ;; esac
    done
    return 1
}

install_llamacpp_engine() (
    valid_sha256 "${ANYTHINGLLM_LLAMACPP_SHA256:-}" || {
        warning "llama.cpp skipped: supply ANYTHINGLLM_LLAMACPP_SHA256 from trusted publisher metadata."
        exit 1
    }
    mkdir -p "$(dirname "$LLAMACPP_ENGINE_DIR")" || exit 1
    stage=$(mktemp -d "$(dirname "$LLAMACPP_ENGINE_DIR")/.llamacpp-stage.XXXXXXXX") || exit 1
    trap 'rm -rf "$stage"' EXIT
    trap 'exit 1' HUP INT TERM
    base="https://cdn.anythingllm.com/support/lemonade/$LEMOND_VERSION/llamacpp-$LLAMACPP_VERSION"
    archive="llamacpp-$LLAMACPP_VERSION-$LLAMACPP_PLATFORM"
    mkdir "$stage/new" || exit 1
    extract_verified_archive "$base/$archive.tar.gz" "$ANYTHINGLLM_LLAMACPP_SHA256" "$stage/new/cpu" 0 || exit 1
    [ -s "$stage/new/cpu/llama-server" ] && [ ! -L "$stage/new/cpu/llama-server" ] || exit 1
    chmod +x "$stage/new/cpu/llama-server" || exit 1
    complete=true
    if valid_sha256 "${ANYTHINGLLM_LLAMACPP_VULKAN_SHA256:-}"; then
        cp -R "$stage/new/cpu" "$stage/new/vulkan" || exit 1
        if ! extract_verified_archive "$base/$archive-vulkan.tar.gz" "$ANYTHINGLLM_LLAMACPP_VULKAN_SHA256" "$stage/new/vulkan" 0; then
            warning "llama.cpp Vulkan update failed; existing engine preserved."
            exit 1
        fi
        [ -s "$stage/new/vulkan/llama-server" ] && [ ! -L "$stage/new/vulkan/llama-server" ] || exit 1
        chmod +x "$stage/new/vulkan/llama-server" || exit 1
    else
        warning "llama.cpp Vulkan skipped: supply ANYTHINGLLM_LLAMACPP_VULKAN_SHA256; CPU backend remains available."
        complete=false
    fi
    if [ -n "$LLAMACPP_CUDA" ]; then
        if valid_sha256 "${ANYTHINGLLM_LLAMACPP_CUDA_SHA256:-}"; then
            extract_verified_archive "$base/$archive-$LLAMACPP_CUDA.tar.gz" "$ANYTHINGLLM_LLAMACPP_CUDA_SHA256" "$stage/new/cuda" 0 || exit 1
            [ -s "$stage/new/cuda/llama-server" ] && [ ! -L "$stage/new/cuda/llama-server" ] || exit 1
            chmod +x "$stage/new/cuda/llama-server" || exit 1
        else
            warning "llama.cpp CUDA skipped: supply ANYTHINGLLM_LLAMACPP_CUDA_SHA256 for $LLAMACPP_CUDA."
            complete=false
        fi
    fi
    # A partial install can provide CPU inference. Never remove a working GPU
    # backend when its replacement lacks a digest or fails verification.
    if { [ -s "$LLAMACPP_ENGINE_DIR/vulkan/llama-server" ] && [ ! -s "$stage/new/vulkan/llama-server" ]; } ||
       { [ -s "$LLAMACPP_ENGINE_DIR/cuda/llama-server" ] && [ ! -s "$stage/new/cuda/llama-server" ]; }; then
        warning "Incomplete optional llama.cpp update; existing engine preserved."
        exit 1
    fi
    if [ "$complete" = true ]; then
        printf '%s' "$LLAMACPP_VERSION:${LLAMACPP_CUDA:-none}" > "$stage/new/.llamacpp-version" || exit 1
    fi
    publish_engine "$stage/new" "$LLAMACPP_ENGINE_DIR" || exit 1
    status "Verified llama.cpp backends installed."
)

has_ollama_models() {
    for blob in "$HOME/.config/anythingllm-desktop/storage/models/ollama/blobs/sha256-"*; do
        [ -e "$blob" ] && return 0
    done
    return 1
}

engine_current() {
    [ "$(cat "$1/$2" 2>/dev/null)" = "$3" ] && [ -s "$1/$4" ] && [ -x "$1/$4" ]
}

install_local_engines() {
    OLLAMA_VERSION=0.20.7
    LEMOND_VERSION=2026.40.0
    LLAMACPP_VERSION=b11425
    FLM_VERSION=1.0.7
    engine_root="$HOME/.config/anythingllm-desktop/storage/engines"
    OLLAMA_ENGINE_DIR="$engine_root/ollama"
    OLLAMA_SHA256="${ANYTHINGLLM_OLLAMA_SHA256:-}"
    # Current AnythingLLM uses lemond for new local models. Preserve old Ollama
    # installations without downloading it unnecessarily on a fresh machine.
    if has_ollama_models && ! engine_current "$OLLAMA_ENGINE_DIR" .ollama-version "$OLLAMA_VERSION" bin/llm; then
        if valid_sha256 "$OLLAMA_SHA256"; then
            install_ollama_engine || warning "Optional Ollama update failed; existing engine preserved."
        else
            warning "Ollama update skipped: supply ANYTHINGLLM_OLLAMA_SHA256 from trusted publisher metadata."
        fi
    fi
    case "$package_arch" in
        arm64) LLAMACPP_PLATFORM=linux-arm64; minimum_glibc=2.38 ;;
        amd64) LLAMACPP_PLATFORM=linux-x64; minimum_glibc=2.34 ;;
    esac
    lemond_archive="lemond-$LEMOND_VERSION-$LLAMACPP_PLATFORM.tar.gz"
    if ! engine_current "$engine_root/lemond" .lemond-version "$LEMOND_VERSION" lemond; then
        install_verified_engine lemond "$LEMOND_VERSION" \
            "https://cdn.anythingllm.com/support/lemonade/$LEMOND_VERSION/$lemond_archive" \
            "${ANYTHINGLLM_LEMOND_SHA256:-}" "$engine_root/lemond" lemond .lemond-version 1 || \
            warning "Optional lemond update skipped; existing engine preserved."
    fi
    if glibc_at_least "$minimum_glibc"; then
        LLAMACPP_ENGINE_DIR="$engine_root/llamacpp"
        LLAMACPP_CUDA=$(select_llamacpp_cuda)
        if ! engine_current "$LLAMACPP_ENGINE_DIR" .llamacpp-version "$LLAMACPP_VERSION:${LLAMACPP_CUDA:-none}" cpu/llama-server; then
            install_llamacpp_engine || warning "Optional llama.cpp update skipped; existing engine preserved."
        fi
    else
        warning "llama.cpp requires glibc $minimum_glibc+ on $LLAMACPP_PLATFORM; local-model backend skipped."
    fi
    if [ "$package_arch" = amd64 ] && has_xdna2_npu; then
        if ! glibc_at_least 2.39; then
            warning "FastFlowLM requires glibc 2.39+ and the amdxdna kernel driver; NPU engine skipped."
        elif ! engine_current "$engine_root/flm" .flm-version "$FLM_VERSION" flm-real || [ ! -x "$engine_root/flm/flm" ]; then
            install_verified_engine FastFlowLM "$FLM_VERSION" \
                "https://cdn.anythingllm.com/support/lemonade/$LEMOND_VERSION/flm-v$FLM_VERSION/flm-v$FLM_VERSION-linux-x64.tar.gz" \
                "${ANYTHINGLLM_FLM_SHA256:-}" "$engine_root/flm" flm-real .flm-version 0 flm || \
                warning "Optional FastFlowLM update skipped; existing engine preserved."
        fi
    fi
}

main() {
SKIP_ENGINES=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --help|-h) usage; return 0 ;;
        --skip-engines) SKIP_ENGINES=1 ;;
        *) usage >&2; error "Unknown option: $1" ;;
    esac
    shift
done
arch=$(uname -m)
[ "$(uname -s)" = "Linux" ] || error 'This script is intended to run on Linux only.'
case "$arch" in
    arm64|aarch64) package_arch=arm64 ;;
    x86_64|amd64) package_arch=amd64 ;;
    *) error "Unsupported Linux architecture: $arch. Supported architectures are x86_64 and arm64." ;;
esac
if [ "$(id -u)" -eq 0 ]; then
    status "This script should not be run as root. Please run it as a regular user."
    exit 1
fi

# Allow custom installation directory via ANYTHING_LLM_INSTALL_DIR environment variable
# Defaults to $HOME if not set
INSTALL_DIR="${ANYTHING_LLM_INSTALL_DIR:-$HOME}"

status "#########################################################"
status " Welcome to the AnythingLLM Desktop Installer"
status " by Mintplex Labs Inc (team@mintplexlabs.com)"
status " Architecture: $arch"
status " Install Directory: $INSTALL_DIR"
status "#########################################################"

if [ "$package_arch" = "arm64" ]; then
    APPIMAGE_NAME=AnythingLLMDesktop-Arm64.AppImage
else
    APPIMAGE_NAME=AnythingLLMDesktop.AppImage
fi
APPIMAGE_URL="https://cdn.anythingllm.com/latest/$APPIMAGE_NAME"
APPIMAGE_FILE="AnythingLLMDesktop.AppImage"
APPIMAGE_SHA256="${ANYTHINGLLM_APPIMAGE_SHA256:-}"

for required in curl sha256sum; do
    command -v "$required" >/dev/null 2>&1 || error "$required is required; install it using your distribution package manager."
done

mkdir -p "$INSTALL_DIR"
INSTALL_DIR=$(cd "$INSTALL_DIR" && pwd)
SHOULD_DOWNLOAD="true"
if [ -f "$INSTALL_DIR/$APPIMAGE_FILE" ]; then
    status "Existing installation found at $INSTALL_DIR/$APPIMAGE_FILE"
    printf '%s' "Do you want to re-download and overwrite it? (y/n): "
    read -r overwrite
    case "$overwrite" in [yY]) ;; *) SHOULD_DOWNLOAD="false" ;; esac
fi

if [ "$SHOULD_DOWNLOAD" = "true" ]; then
    status "Downloading AnythingLLM Desktop..."
    download_appimage || error "AppImage download failed; existing installation preserved."
fi

if [ "$SKIP_ENGINES" -eq 0 ]; then
    install_local_engines
fi

status "AnythingLLM Desktop is ready to run!"
status "$INSTALL_DIR/$APPIMAGE_FILE to start AnythingLLMDesktop"
status "\e[36mHeads up!\e[0m You can rerun this installer anytime to get the latest version of AnythingLLM without effecting your existing data."
status "Documentation: https://docs.anythingllm.com"
status "Issues: https://github.com/Mintplex-Labs/anything-llm"
status "\e[36mThanks for using AnythingLLM!\e[0m\n\n"

status "Next, we will create the desktop launcher. No AppArmor confinement profile"
status "is generated. Optional engines without a trusted checksum are skipped."

check_or_create_desktop_profile
check_to_create_apparmor_profile

printf '%s' "Do you want to start AnythingLLMDesktop now? (y/n): "

read -r start
case "$start" in [yY]) start="y" ;; esac
if [ "$start" = "y" ]; then
    "$INSTALL_DIR/$APPIMAGE_FILE"
fi
}

# Source helpers for fixture tests without downloading or changing this host.
if [ "${ANYTHINGLLM_SOURCE_ONLY:-0}" != 1 ]; then
    main "$@"
fi
