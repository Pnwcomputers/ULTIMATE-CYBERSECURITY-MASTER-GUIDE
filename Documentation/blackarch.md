# 🖥️ BlackArch Linux Reference

**⚡ Jump to:** [10. Pacman Quick Reference](#-10-pacman-quick-reference) · [16. Arch Maintenance Checklist](#️-16-arch-maintenance-checklist)

## 🎯 Purpose

Quick-reference commands for bootstrapping and maintaining a BlackArch or Arch-based penetration testing environment - covering repository installation, network adapter activation, pacman keyring management, mirror optimization, tool category installation, and full system upgrades.

## ⚙️ Function

Covers: adding the BlackArch repository to Arch/Manjaro via `strap.sh` or manual method, installing tools by category or individually, bringing up network adapters and DHCP, enabling NetworkManager, clearing/regenerating GNUPG keyring, setting BlackArch and Arch mirrors, removing conflicting packages, running full system updates, and searching for tools.

## 🏆 Goal

Serve as a copy-paste command reference for the initial BlackArch setup steps, tool category installation, and routine maintenance tasks that are easily forgotten between uses.

## 📋 When To Use

- Initial setup after installing Arch or Manjaro to add the BlackArch repository overlay
- Adding BlackArch as a repository to an existing Arch/Manjaro install
- Recovering from broken pacman keyring errors
- Resolving package conflicts before a major system update
- Activating a new wireless or USB network adapter in a live environment
- Installing tools by category for a specific engagement type

## 📑 Table Of Contents

- [1. Add The BlackArch Repository](#-1-add-the-blackarch-repository)
- [2. Identify & Bring Up Network Adapters](#-2-identify--bring-up-network-adapters)
- [3. Enable NetworkManager](#-3-enable-networkmanager)
- [4. Fix Pacman Keyring](#-4-fix-pacman-keyring)
- [5. Optimize Mirrors](#-5-optimize-mirrors)
- [6. Full System Update](#-6-full-system-update)
- [7. Resolve Package Conflicts](#-7-resolve-package-conflicts)
- [8. Install BlackArch Tools](#-8-install-blackarch-tools)
- [9. Search For Tools](#️-9-search-for-tools)
- [10. Pacman Quick Reference](#-10-pacman-quick-reference)
- [11. AUR Helpers](#-11-aur-helpers)
- [12. makepkg & PKGBUILD](#️-12-makepkg--pkgbuild)
- [13. pacman Cache Management (paccache)](#-13-pacman-cache-management-paccache)
- [14. Kernel & Module Management](#-14-kernel--module-management)
- [15. pacman.conf Reference](#-15-pacmanconf-reference)
- [16. Arch Maintenance Checklist](#️-16-arch-maintenance-checklist)
- [See Also](#-see-also)

<a id="1-add-the-blackarch-repository"></a>
## 📌 1. Add The BlackArch Repository

BlackArch is used as a **repository overlay** on top of a standard Arch Linux or Manjaro install. You do not need to install a separate distro.

### Method 1: strap.sh (Recommended)

The official and fastest way to bootstrap the BlackArch repository.

```bash
# Download and verify the strap script
curl -O https://blackarch.org/strap.sh

# Verify against the SHA1 currently published at https://blackarch.org/downloads.html
# (official form: echo <published-sha1> strap.sh | sha1sum -c)
sha1sum strap.sh

# Run as root
sudo bash strap.sh
```

> **Note:** The SHA1 checksum is posted on https://blackarch.org/downloads.html — always verify before executing any bootstrap script.

### Method 2: Manual pacman.conf Edit

If you prefer not to run strap.sh, add the repo manually.

```bash
# Add to /etc/pacman.conf
[blackarch]
Server = https://www.blackarch.org/blackarch/$repo/os/$arch
```

Then import the BlackArch signing key:
```bash
sudo pacman-key --recv-keys 4345771566D76038C7FEB43863EC0ADBEA87E4E3
sudo pacman-key --lsign-key 4345771566D76038C7FEB43863EC0ADBEA87E4E3
sudo pacman -Syu
```

<a id="2-identify-and-bring-up-network-adapters"></a>
## 🌐 2. Identify & Bring Up Network Adapters

Reference blocks with angle-bracket fields document command forms. Replace the fields with locally verified values and confirm your distribution uses the named tools.

```text
# List all interfaces
ip link show

# Bring up an interface
sudo ip link set <dev> up

# Request DHCP lease (verbose)
sudo dhclient <dev>
sudo dhclient -v <dev>
```

<a id="3-enable-networkmanager"></a>
## 🌐 3. Enable NetworkManager

```bash
# Enable and start NetworkManager at boot
sudo systemctl enable --now NetworkManager

# Open the NetworkManager text UI (interactive connection config)
sudo nmtui
```

<a id="4-fix-pacman-keyring"></a>
## 🩹 4. Fix Pacman Keyring

Do not delete `/etc/pacman.d/gnupg` as a routine repair step, and do not install
keyrings with a database-only sync (`-Sy`). First check that the system clock is
correct. For a new repository setup, use the official BlackArch bootstrap and
signature-verification instructions. If package signature verification still
fails, stop and follow the current [Arch Linux package-signing recovery guidance](https://wiki.archlinux.org/title/Pacman/Package_signing)
for the specific error; do not disable signature checks or blindly reset the keyring.

Once package trust is working, perform a full system upgrade and include keyring
updates in the same transaction when needed:

```bash
sudo pacman -Syu archlinux-keyring blackarch-keyring
```

Arch-based distributions differ in their keyring recovery steps. Follow the
instructions for the installed distribution and avoid partial upgrades.

<a id="5-optimize-mirrors"></a>
## 📌 5. Optimize Mirrors

### Arch/Manjaro Mirrors (Via Reflector)

```bash
sudo pacman -S reflector
sudo reflector --country US --age 12 --protocol https --sort rate --save /etc/pacman.d/mirrorlist
```

### BlackArch Mirror List

To use a specific regional BlackArch mirror, edit or replace the server line in `/etc/pacman.conf`:

```
Server = https://www.blackarch.org/blackarch/$repo/os/$arch
```

A full mirror list is at: https://blackarch.org/downloads.html#mirror-list

<a id="6-full-system-update"></a>
## 🆕 6. Full System Update

Review package changes before confirming a full system upgrade; avoid `--noconfirm` so you can inspect the transaction.

```bash
sudo pacman -Syu
```

Do not use a global `--overwrite '*'` or `-Rdd` as a general repair step. `--overwrite` bypasses file-conflict checks, while `-Rdd` disables dependency checks. For a conflict, stop, inspect the exact package/file and transaction, back up affected data, and follow the [pacman manual](https://man.archlinux.org/man/pacman.8) and package-maintainer guidance. Use only the narrowest justified recovery action after understanding its effects.

<a id="7-resolve-package-conflicts"></a>
## 📌 7. Resolve Package Conflicts

Do not remove packages preemptively. Identify the specific conflicting file and package with pacman output and database queries, then resolve it using the distribution's documented package transaction and a tested backup/rollback plan.

<a id="8-install-blackarch-tools"></a>
## 📦 8. Install BlackArch Tools

BlackArch provides ~2,800+ tools organized by category. Install individually or by group.

### Install All Tools (Large Download — ~50+ GB)

```bash
sudo pacman -S blackarch
```

### Install By Category (Recommended)

Install only the tools relevant to your work:

```bash
# List all available tool groups
sudo pacman -Sg | grep blackarch

# Show tools in a specific group
pacman -Sg blackarch-wireless

# Install a specific tool group
sudo pacman -S blackarch-wireless        # Wi-Fi auditing tools
sudo pacman -S blackarch-exploitation    # Exploitation frameworks
sudo pacman -S blackarch-recon           # Reconnaissance tools
sudo pacman -S blackarch-webapp          # Web application testing
sudo pacman -S blackarch-forensic        # Digital forensics tools
sudo pacman -S blackarch-crypto          # Cryptography tools
sudo pacman -S blackarch-networking      # Network attack tools
sudo pacman -S blackarch-scanner         # Port/vulnerability scanners
sudo pacman -S blackarch-social          # Social engineering tools
sudo pacman -S blackarch-bluetooth       # Bluetooth attack tools
sudo pacman -S blackarch-mobile          # Mobile security tools
sudo pacman -S blackarch-nfc             # NFC/RFID tools
sudo pacman -S blackarch-reversing       # Reverse engineering tools
sudo pacman -S blackarch-binary          # Binary analysis tools
sudo pacman -S blackarch-malware         # Malware analysis
sudo pacman -S blackarch-misc            # Miscellaneous tools
```

### Install A Specific Tool

```text
sudo pacman -S <toolname>

# Examples
sudo pacman -S aircrack-ng
sudo pacman -S metasploit
sudo pacman -S bettercap
sudo pacman -S wireshark-qt
sudo pacman -S nmap
```

<a id="9-search-for-tools"></a>
## 🛠️ 9. Search For Tools

```text
# Search in BlackArch repo by name
pacman -Ss <keyword>

# Example: find all Wi-Fi related tools
pacman -Ss wireless | grep blackarch

# Search tool descriptions on the BlackArch website
# https://blackarch.org/tools.html

# List all installed packages from BlackArch
pacman -Sl blackarch | grep '\[installed\]'
```

<a id="10-pacman-quick-reference"></a>
## ⚡ 10. Pacman Quick Reference

| Command | Purpose |
|---------|---------|
| `sudo pacman -S <pkg>` | Install a package |
| `sudo pacman -Syu` | Update all packages |
| `sudo pacman -Rns <pkg>` | Remove package + config + orphan deps |
| `pacman -Q <pkg>` | Inspect whether a package is installed |
| `pacman -Q <pkg>` | Check if package is installed |
| `pacman -Qm` | List packages not in any repo (manually installed) |
| `pacman -Ss <keyword>` | Search available packages |
| `pacman -Qs <keyword>` | Search installed packages |
| `pacman -Sg <group>` | List packages in a group |
| `sudo pacman -Sc` | Clean old cached packages |
| `sudo pacman -Scc` | Clean entire cache |
| `sudo paccache -r` | Keep only last 3 versions in cache |

<a id="11-aur-helpers"></a>
## 📌 11. AUR Helpers

The Arch User Repository (AUR) contains community-maintained build scripts for virtually any Linux software. AUR helpers automate the build/install process.

### Install yay (Most Common)

```bash
sudo pacman -S base-devel git
git clone https://aur.archlinux.org/yay.git
cd yay && makepkg -si
```

### Install paru (Rust-Based, Stricter PKGBUILD Review)

```bash
git clone https://aur.archlinux.org/paru.git
cd paru && makepkg -si
```

### AUR Helper Comparison

| Task | yay | paru | pamac |
| :--- | :--- | :--- | :--- |
| Update all (incl. AUR) | `yay -Syu` | `paru -Syu` | `pamac update` |
| Install | `yay -S <pkg>` | `paru -S <pkg>` | `pamac install <pkg>` |
| Search | `yay -Ss <kw>` | `paru -Ss <kw>` | `pamac search <kw>` |
| Remove cleanly | `yay -Rns <pkg>` | `paru -Rns <pkg>` | `pamac remove <pkg>` |
| List AUR packages | `yay -Qm` | `paru -Qm` | `pamac list -m` |
| Update git-tracked AUR | `yay --devel -Syu` | `paru --devel -Syu` | — |
| Open PKGBUILD before build | — | `paru --fm nvim -S <pkg>` | — |

<a id="12-makepkg-and-pkgbuild"></a>
## 🛠️ 12. makepkg & PKGBUILD

Build packages manually from AUR or custom PKGBUILDs.

```text
# Clone an AUR package and build it
git clone https://aur.archlinux.org/<pkg>.git
cd <pkg>
makepkg -si          # -s: install deps, -i: install result

# Common makepkg flags
makepkg -s           # Install missing dependencies
makepkg -i           # Install the package after building
makepkg -c           # Clean build directory after build
makepkg -f           # Force rebuild even if package already built
makepkg --skipchecksums     # Skip checksum validation (not recommended)
makepkg --skippgpcheck      # Skip PGP signature check (not recommended)

# Build without installing (creates .pkg.tar.zst)
makepkg

# Install a manually built package
sudo pacman -U <package>.pkg.tar.zst
```

### Minimal PKGBUILD Template

```bash
# Maintainer: Your Name <email>
pkgname=mypackage
pkgver=1.0.0
pkgrel=1
pkgdesc="Short description"
arch=('x86_64')
url="https://example.com"
license=('MIT')
depends=('python')
makedepends=('python-build' 'python-installer' 'python-wheel' 'python-setuptools')
source=("$pkgname-$pkgver.tar.gz::https://example.com/releases/v$pkgver.tar.gz")
sha256sums=('SKIP')     # Replace with actual checksum

# Direct `setup.py build/install` is deprecated; current Arch Python package
# guidelines build a wheel and install it with python-installer.
build() {
    cd "$pkgname-$pkgver"
    python -m build --wheel --no-isolation
}

package() {
    cd "$pkgname-$pkgver"
    python -m installer --destdir="$pkgdir" dist/*.whl
}
```

<a id="13-pacman-cache-management-paccache"></a>
## 📌 13. pacman Cache Management (paccache)

```bash
# Install paccache (part of pacman-contrib)
sudo pacman -S pacman-contrib

# Keep last 3 versions of each cached package (default)
sudo paccache -r

# Keep only last 1 version
sudo paccache -rk1

# Remove all cached versions of uninstalled packages
sudo paccache -ruk0

# Enable automatic cache cleanup (weekly timer)
sudo systemctl enable --now paccache.timer
```

<a id="14-kernel-and-module-management"></a>
## 💻 14. Kernel & Module Management

```text
# List installed kernels
pacman -Q | grep linux

# Install alternate kernels
sudo pacman -S linux-lts          # LTS kernel
sudo pacman -S linux-zen          # Zen kernel (desktop-optimized)
sudo pacman -S linux-hardened     # Hardened/security kernel

# Install kernel headers (required for DKMS drivers like rtl8812au)
sudo pacman -S linux-headers      # For standard linux kernel
sudo pacman -S linux-lts-headers  # For linux-lts kernel

# List loaded kernel modules
lsmod

# Load a module
sudo modprobe <module_name>

# Load module with parameters
sudo modprobe <module_name> param=value

# Unload a module
sudo modprobe -r <module_name>

# Show module info
modinfo <module_name>

# Permanently load a module at boot
echo "<module_name>" | sudo tee /etc/modules-load.d/<module_name>.conf

# Blacklist a module (prevent auto-load)
echo "blacklist <module_name>" | sudo tee /etc/modprobe.d/blacklist-<module_name>.conf

# Rebuild DKMS modules for current kernel
sudo dkms autoinstall

# Regenerate initramfs (after kernel or module config changes)
sudo mkinitcpio -P
```

<a id="15-pacmanconf-reference"></a>
## 📚 15. pacman.conf Reference

Key options in `/etc/pacman.conf`:

```ini
# General options belong in the existing [options] section,
# which must come before any repository sections
[options]
# Enable colored output
Color
# Enable verbose package lists (shows old→new versions during upgrade)
VerbosePkgLists
# Enable parallel downloads (default: 5)
ParallelDownloads = 5

# Enable multilib (32-bit support — needed for Wine, Steam)
[multilib]
Include = /etc/pacman.d/mirrorlist

# Add BlackArch repo
[blackarch]
Server = https://www.blackarch.org/blackarch/$repo/os/$arch
```

```bash
# Edit pacman config
sudo nvim /etc/pacman.conf

# Refresh packages with a full system upgrade after editing
sudo pacman -Syu
```

<a id="16-arch-maintenance-checklist"></a>
## ☑️ 16. Arch Maintenance Checklist

Run these periodically to keep an Arch/Manjaro/BlackArch system healthy:

```bash
# 1. Update everything (official repos)
sudo pacman -Syu

# 2. Update AUR packages including git-tracking ones
yay -Syu --devel

# 3. Remove orphaned packages: read the list first, it can include tools you installed as a dependency and still use
pacman -Qdt
sudo pacman -Rns $(pacman -Qdtq)

# 4. Clean old package cache (keep last 3 versions)
sudo paccache -r

# 5. Check for .pacnew / .pacsave config files to merge
sudo find /etc -name "*.pacnew" -o -name "*.pacsave" 2>/dev/null

# 6. Check for failed services
systemctl --failed

# 7. Check systemd journal disk usage and trim
sudo journalctl --disk-usage
sudo journalctl --vacuum-size=500M

# 8. Rebuild DKMS modules if kernel was updated
sudo dkms autoinstall
```

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - Documentation section index: all guides and cheat sheets in this directory
- [LinuxCheatSheet.md](LinuxCheatSheet.md) - Full Debian/apt + Arch/pacman combined reference; WSL2 section
- [ArchLinux_CheatSheet.md](ArchLinux_CheatSheet.md) - Arch-flavored version of LinuxCheatSheet.md: same 15-section structure, all commands tailored for Arch/pacman
- [../Scripts/pnwc_install_tools.sh](../Scripts/pnwc_install_tools.sh) - Automated cybersecurity tool installer for Arch/Manjaro (pacman/BlackArch repo)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
