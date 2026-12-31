#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "============================================================"
echo "  PNWC Manjaro / Arch Hardware Test Bench Tool Installer"
echo "============================================================"

if ! command -v pacman >/dev/null 2>&1; then
  echo "This installer is intended for Manjaro / Arch systems with pacman."
  exit 1
fi

PNWC_SRC_DIR="${PNWC_SRC_DIR:-$HOME/src}"

# Full upstream commit IDs pin the selected source state and prevent a moving
# ref from silently changing the build. A commit hash and HTTPS origin do not prove
# author identity, source review, or safety. Inspect upstream changes before updating
# pins or installing the resulting binaries system-wide.
MEMTEST_VULKAN_REPO="https://github.com/GpuZelenograd/memtest_vulkan.git"
MEMTEST_VULKAN_COMMIT="fd9ff59cde85cf11e25263e3f32d7adae0ba5e3b"
GPU_BURN_REPO="https://github.com/wilicc/gpu-burn.git"
GPU_BURN_COMMIT="0d19c94dcb2e9b6858b7586a4c327674cd67113b"
STRESSAPPTEST_REPO="https://github.com/stressapptest/stressapptest.git"
STRESSAPPTEST_COMMIT="73b9df227e89cd52b09852056843610722b7b7ae"

checkout_pinned_source() {
  local source_dir="$1"
  local repository="$2"
  local commit="$3"
  local origin actual worktree_state

  if [ -e "$source_dir" ] && [ ! -d "$source_dir/.git" ]; then
    echo "ERROR: $source_dir exists but is not a Git checkout."
    return 1
  fi

  if [ -d "$source_dir/.git" ]; then
    origin="$(git -C "$source_dir" remote get-url origin)"
    if [ "$origin" != "$repository" ]; then
      echo "ERROR: unexpected origin for $source_dir: $origin"
      return 1
    fi
    worktree_state="$(git -C "$source_dir" status --porcelain --untracked-files=all)"
    if [ -n "$worktree_state" ]; then
      echo "ERROR: refusing to build from a modified or untracked checkout: $source_dir"
      echo "Review or remove local changes before retrying."
      return 1
    fi
  else
    git clone --no-checkout "$repository" "$source_dir"
  fi

  git -C "$source_dir" fetch --no-tags origin "$commit"
  git -C "$source_dir" checkout --detach "$commit"
  actual="$(git -C "$source_dir" rev-parse HEAD)"
  if [ "$actual" != "$commit" ]; then
    echo "ERROR: checked out $actual instead of pinned $commit."
    return 1
  fi
  worktree_state="$(git -C "$source_dir" status --porcelain --untracked-files=all)"
  if [ -n "$worktree_state" ]; then
    echo "ERROR: pinned checkout is not clean; refusing to build: $source_dir"
    return 1
  fi
  echo "Verified canonical origin, clean worktree, and pinned commit: $repository @ $actual"
}

# ── CUDA path detection ────────────────────────────────────────────
# Arch / Manjaro CUDA commonly installs under /opt/cuda.
# gpu-burn's Makefile specifically expects CUDAPATH, not CUDA_HOME.
detect_cuda_root() {
  local candidate=""

  for candidate in \
    "${CUDAPATH:-}" \
    "${CUDA_HOME:-}" \
    "${CUDA_PATH:-}" \
    /opt/cuda \
    /usr/local/cuda \
    /usr; do
    if [ -n "$candidate" ] && [ -x "$candidate/bin/nvcc" ]; then
      printf "%s" "$candidate"
      return 0
    fi
  done

  if command -v nvcc >/dev/null 2>&1; then
    local nvcc_path
    nvcc_path="$(command -v nvcc)"
    printf "%s" "$(dirname "$(dirname "$nvcc_path")")"
    return 0
  fi

  return 1
}

configure_cuda_env() {
  local cuda_root="$1"

  export CUDAPATH="$cuda_root"
  export CUDA_HOME="$cuda_root"
  export CUDA_PATH="$cuda_root"
  export CUDACXX="$cuda_root/bin/nvcc"

  export PATH="$cuda_root/bin:$PATH"
  export CPATH="$cuda_root/include:${CPATH:-}"
  export LIBRARY_PATH="$cuda_root/lib64:${LIBRARY_PATH:-}"
  export LD_LIBRARY_PATH="$cuda_root/lib64:${LD_LIBRARY_PATH:-}"
}

patch_gpu_burn_makefile_if_needed() {
  local cuda_root="$1"

  if [ ! -f Makefile ]; then
    echo "ERROR: gpu-burn Makefile not found in $(pwd)"
    return 1
  fi

  # Keep a clean copy for troubleshooting. Do not overwrite it on reruns.
  if [ ! -f Makefile.pnwc-original ]; then
    cp -f Makefile Makefile.pnwc-original
  fi

  # Test the exact command make plans to run. If it still shows /bin/nvcc
  # or -I/include, CUDAPATH is not being applied correctly.
  local preview=""
  preview="$(make -n CUDAPATH="$cuda_root" compare.fatbin 2>/dev/null || true)"

  if printf "%s\n" "$preview" | grep -Eq '(^|[[:space:]])/bin/nvcc([[:space:]]|$)|-I/include([[:space:]]|$)'; then
    echo "WARN: gpu-burn Makefile is still resolving CUDA incorrectly."
    echo "      Applying PNWC Arch/Manjaro CUDA path shim."

    {
      echo "# PNWC Arch/Manjaro CUDA path shim"
      echo "# Upstream gpu-burn autodetects /usr/bin/nvcc and /usr/local/cuda/bin/nvcc,"
      echo "# while Manjaro/Arch commonly installs CUDA under /opt/cuda."
      echo "CUDAPATH ?= $cuda_root"
      echo
      cat Makefile.pnwc-original
    } > Makefile
  fi

  # Do not disable nvcc's supported-host-compiler check. NVIDIA warns that an
  # unsupported host compiler can fail or produce incorrect runtime behavior.
  # If this pinned source cannot build with the supported installed toolchain,
  # leave gpu-burn unavailable rather than silently bypassing the compatibility gate.

  preview="$(make -n CUDAPATH="$cuda_root" compare.fatbin 2>/dev/null || true)"

  if printf "%s\n" "$preview" | grep -Eq '(^|[[:space:]])/bin/nvcc([[:space:]]|$)|-I/include([[:space:]]|$)'; then
    echo "ERROR: gpu-burn Makefile still resolves CUDA incorrectly after patch."
    echo "Preview:"
    printf "%s\n" "$preview" | head -20
    return 1
  fi

  echo "gpu-burn Makefile preview:"
  printf "%s\n" "$preview" | grep -E 'nvcc|std=c\+\+|allow-unsupported|I/' | head -10 || true
}
echo
echo "[1/8] Updating package database and installing core tools..."
sudo pacman -Syu --needed

sudo pacman -S --needed \
  base-devel git make gcc cmake ninja pkgconf rust cargo curl unzip jq \
  python python-pip \
  stress-ng fio memtester sysbench libaio 7zip openssl \
  inxi dmidecode smartmontools nvme-cli pciutils usbutils \
  lm_sensors lshw hwinfo util-linux \
  vulkan-tools mesa-utils vkmark glmark2 \
  intel-gpu-tools nvtop

echo
echo "[2/8] Installing AMD Radeon diagnostic tools..."
if ! sudo pacman -S --needed \
  mesa vulkan-radeon \
  amdsmi amdgpu_top radeontop; then
  echo "WARN: One or more AMD packages failed to install."
  echo "      Continue if this bench does not need AMD Radeon testing."
fi

echo
echo "[3/8] Installing NVIDIA diagnostic tools..."
if ! sudo pacman -S --needed \
  nvidia-utils cuda opencl-nvidia; then
  echo "WARN: One or more NVIDIA/CUDA packages failed to install."
  echo "      Continue if this bench does not need NVIDIA testing."
fi

CUDA_ROOT=""
if CUDA_ROOT="$(detect_cuda_root)"; then
  configure_cuda_env "$CUDA_ROOT"
  echo "CUDA detected at: $CUDA_ROOT"
else
  echo "CUDA root was not detected yet. NVIDIA gpu-burn will be skipped unless CUDA is fixed."
fi

echo
echo "[4/8] Building and installing memtest_vulkan..."
mkdir -p "$PNWC_SRC_DIR"
cd "$PNWC_SRC_DIR"

checkout_pinned_source "$PNWC_SRC_DIR/memtest_vulkan" \
  "$MEMTEST_VULKAN_REPO" "$MEMTEST_VULKAN_COMMIT"
# With Resizable BAR on, upstream picks CPU-visible VRAM, which the NVIDIA driver
# only hands out in blocks of about 4 GB, so most of a larger card is never tested.
# Build a patched copy and leave the verified checkout clean.
MEMTEST_BUILD_DIR="$(mktemp -d)"
git -C "$PNWC_SRC_DIR/memtest_vulkan" archive HEAD | tar -x -C "$MEMTEST_BUILD_DIR"
cd "$MEMTEST_BUILD_DIR"
patch -p1 < "$SCRIPT_DIR/patches/memtest_vulkan-full-vram.patch"
cargo build --release
sudo install -m 755 target/release/memtest_vulkan /usr/local/bin/memtest_vulkan

echo
echo "[5/8] Building and installing gpu-burn..."

mkdir -p "$PNWC_SRC_DIR"

if ! command -v nvidia-smi >/dev/null 2>&1; then
  echo "WARN: nvidia-smi was not found."
  echo "      Skipping gpu-burn because this does not currently look like an NVIDIA-ready bench."
  echo "      If this is an NVIDIA test bench, confirm the NVIDIA driver is installed and loaded."
elif ! CUDA_ROOT="$(detect_cuda_root)"; then
  echo "WARN: CUDA root was not detected."
  echo "      gpu-burn was not built."
  echo "      Check:"
  echo "        command -v nvcc"
  echo "        ls -l /opt/cuda/bin/nvcc"
  echo "        sudo pacman -S --needed cuda nvidia-utils opencl-nvidia"
else
  configure_cuda_env "$CUDA_ROOT"

  echo "Using CUDA root: $CUDA_ROOT"
  echo "Using nvcc:      $(command -v nvcc)"
  echo "Using CUDAPATH:  $CUDAPATH"

  if [ ! -x "$CUDA_ROOT/bin/nvcc" ]; then
    echo "ERROR: nvcc was expected at:"
    echo "       $CUDA_ROOT/bin/nvcc"
    echo "       but it was not executable."
  elif [ ! -f "$CUDA_ROOT/include/cublas_v2.h" ]; then
    echo "ERROR: CUDA was found, but cuBLAS header was not found:"
    echo "       $CUDA_ROOT/include/cublas_v2.h"
    echo
    echo "gpu-burn requires cublas_v2.h."
    echo "Try locating the package that provides it:"
    echo "  sudo pacman -Fy"
    echo "  pacman -F cublas_v2.h"
  else
    cd "$PNWC_SRC_DIR"

    checkout_pinned_source "$PNWC_SRC_DIR/gpu-burn" \
      "$GPU_BURN_REPO" "$GPU_BURN_COMMIT"
    cd "$PNWC_SRC_DIR/gpu-burn"

    patch_gpu_burn_makefile_if_needed "$CUDA_ROOT"

    make clean CUDAPATH="$CUDA_ROOT" || true

    if make CUDAPATH="$CUDA_ROOT" \
            CUDA_HOME="$CUDA_ROOT" \
            CUDA_PATH="$CUDA_ROOT"; then

      if [ ! -f gpu_burn ]; then
        echo "ERROR: gpu-burn build completed but gpu_burn binary was not created."
        echo "       Check the make output above for CUDA/compiler errors."
      else
        sudo install -m 755 gpu_burn /usr/local/bin/gpu-burn
        sudo ln -sf /usr/local/bin/gpu-burn /usr/local/bin/gpu_burn
        # gpu_burn loads compare.fatbin from its working directory by default
        # (upstream: #define COMPARE_KERNEL "compare.fatbin"; -c FILE overrides).
        # nvidia_gpu_tester.py runs gpu-burn from this directory.
        if [ -f compare.fatbin ]; then
          sudo install -D -m 644 compare.fatbin /usr/local/share/gpu-burn/compare.fatbin
        else
          echo "WARN: compare.fatbin was not created; gpu-burn cannot run outside the build directory."
        fi

        echo "gpu-burn installed:"
        command -v gpu-burn || true
        command -v gpu_burn || true
      fi
    else
      echo "WARN: gpu-burn still failed to build."
      echo "      Check the CUDA toolkit's supported host-compiler matrix."
      echo "      Do not bypass nvcc's compatibility check to force this build."
      echo "      The rest of the PNWC test bench tools are still usable."
      echo "      You can skip --gpu-burn and use memtest_vulkan, vkmark, and glmark2 instead."
    fi

    # Remove only the compatibility patch created by this installer so the
    # source checkout returns to its pinned, clean state for future runs.
    git -C "$PNWC_SRC_DIR/gpu-burn" checkout -- Makefile
    rm -f "$PNWC_SRC_DIR/gpu-burn/Makefile.pnwc-original"
  fi
fi

echo
echo "[6/8] Building and installing stressapptest..."
# Used by ram_deep_tester.py. Built outside the checkout so the pinned source stays clean.
if checkout_pinned_source "$PNWC_SRC_DIR/stressapptest" \
     "$STRESSAPPTEST_REPO" "$STRESSAPPTEST_COMMIT" \
   && mkdir -p "$PNWC_SRC_DIR/stressapptest-build" \
   && cd "$PNWC_SRC_DIR/stressapptest-build" \
   && ../stressapptest/configure \
   && make -j"$(nproc)"; then
  sudo install -m 755 src/stressapptest /usr/local/bin/stressapptest
else
  echo "WARN: stressapptest was not built. The RAM controller traffic test will use stress-ng instead."
fi
cd "$PNWC_SRC_DIR"

echo
echo "[7/8] Sensor detection reminder..."
echo "Run this once interactively if sensors are missing or incomplete:"
echo "  sudo sensors-detect --auto"
echo "Then verify:"
echo "  sensors"

echo
echo "[8/8] Tool verification..."
echo
echo "== Core tools =="
for bin in \
  python git make gcc cmake ninja cargo rustc curl jq unzip \
  inxi dmidecode sysbench memtester fio stress-ng 7z openssl \
  smartctl nvme sensors lspci lsusb lshw hwinfo \
  glmark2 vkmark vulkaninfo glxinfo intel_gpu_top nvtop; do
  printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo '❌ NOT FOUND')"
done

echo
echo "== AMD tools =="
for bin in amd-smi amdgpu_top radeontop; do
  printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo 'optional / not installed')"
done

echo
echo "== NVIDIA tools =="
for bin in nvidia-smi nvcc; do
  printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo 'optional / not installed')"
done

if command -v nvidia-smi >/dev/null 2>&1; then
  for bin in gpu-burn gpu_burn; do
    printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo '❌ NOT FOUND - needed for --gpu-burn')"
  done
else
  for bin in gpu-burn gpu_burn; do
    printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo 'optional / NVIDIA only')"
  done
fi

echo
echo "== GPU memory tools =="
for bin in memtest_vulkan; do
  printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo '❌ NOT FOUND')"
done

echo
echo "== Optional/manual tools =="
for bin in stressapptest mprime kdiskmark phoronix-test-suite GpuTest s-tui turbostat; do
  printf "%-22s %s\n" "$bin" "$(command -v "$bin" || echo 'optional / not installed')"
done

echo
echo "============================================================"
echo "  PNWC test bench tool installation complete."
echo "============================================================"
