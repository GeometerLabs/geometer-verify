#!/usr/bin/env bash
# measure.sh: computes the AMD SEV-SNP launch measurement the sealed gateway image should produce, and writes
# measurement.json. Uses sev-snp-measure (Apache-2.0, pinned in inputs.lock) and the build's UKI.
#
# Two modes, because where the machine runs decides what a launch measurement can mean (README.md has the long form):
#
#   --mode direct-boot   The host (QEMU/KVM on hardware we or a provider control) boots the guest with an AmdSev OVMF,
#                        passing kernel, initrd and command line directly; the firmware hashes all three into the
#                        measured launch state. The measurement then COVERS the image: kernel, initrd (inside the UKI),
#                        the command line with the dm-verity root hash, therefore the root file system, therefore
#                        the gateway, the model server, the model weights and the config. The checker pins THIS number.
#
#   --mode gcp           Google Compute Engine's SEV-SNP guests boot Google's own firmware from the disk. The chip
#                        measures only that firmware (plus vCPU state), never our kernel, UKI or disk. The number
#                        computed here is Google's firmware measurement. It is the same for every image, so
#                        pinning it in a release proves nothing about OUR code. The file says so (covers_image: false)
#                        and names the value differently (gcp_firmware_measurement), so it cannot be mistaken
#                        for a pin. The UKI's expected TPM PCR 11 is added for the vTPM route (Deferred D66).
#
# Usage:  measure.sh --mode direct-boot|gcp --ovmf PATH [--build-dir DIR] [--out FILE]
# Runs in Docker (the pinned builder image) unless sev-snp-measure and objcopy are already on PATH (MEASURE_LOCAL=1).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=inputs.lock
source "$here/inputs.lock"

mode="" ovmf="" build="$here/build" out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) mode="$2"; shift 2 ;;
    --ovmf) ovmf="$2"; shift 2 ;;
    --build-dir) build="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --inner) shift ;;   # set by the Docker re-run below
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ "$mode" == "direct-boot" || "$mode" == "gcp" ]] || { echo "--mode must be direct-boot or gcp" >&2; exit 2; }
[[ -f "$ovmf" ]] || { echo "--ovmf PATH is required: the firmware file (see inputs.lock)" >&2; exit 2; }
out="${out:-$build/out/measurement.json}"

# The firmware is an input to the measurement, so it is pinned by hash like everything else.
want_ovmf="$OVMF_SHA256"; [[ "$mode" == "gcp" ]] && want_ovmf="$GCE_OVMF_SHA256"
if [[ "$want_ovmf" == *PENDING* ]]; then
  echo "inputs.lock: the firmware hash for mode $mode is PENDING. Pick the firmware, pin its SHA-256, then run again." >&2
  exit 2
fi
got_ovmf="$(sha256sum "$ovmf" | cut -d' ' -f1)"
[[ "$got_ovmf" == "$want_ovmf" ]] || { echo "firmware hash $got_ovmf is not the pinned $want_ovmf" >&2; exit 2; }

# ---- Re-run inside the pinned builder image unless the tools are already here ----------------------------------------
if [[ "${MEASURE_LOCAL:-}" != "1" ]]; then
  docker build --build-arg "DEBIAN_IMAGE=$DEBIAN_IMAGE" --build-arg "DEBIAN_SNAPSHOT=$DEBIAN_SNAPSHOT" \
    --build-arg "MKOSI_REPO=$MKOSI_REPO" --build-arg "MKOSI_COMMIT=$MKOSI_COMMIT" \
    -f "$here/Dockerfile.builder" --target mkosi -t trust-gateway-mkosi:build "$here/../.."
  docker run --rm --entrypoint /bin/bash -v "$here:/image:ro" -v "$(realpath "$build"):/work" -v "$(realpath "$ovmf"):/ovmf.fd:ro" \
    -e MEASURE_LOCAL=1 trust-gateway-mkosi:build /image/measure.sh --inner --mode "$mode" --ovmf /ovmf.fd --build-dir /work --out /work/out/measurement.json
  [[ "$out" == "$build/out/measurement.json" ]] || cp "$build/out/measurement.json" "$out"
  exit 0
fi

# ---- From here on: running where sev-snp-measure's dependencies (python3-cryptography) and binutils exist ----------
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
uki="$build/out/trust-gateway.efi"
[[ -f "$uki" ]] || { echo "no UKI at $uki: run build.sh first" >&2; exit 2; }

# sev-snp-measure from PyPI's source archive, accepted only with the pinned hash, installed without network or deps.
if ! command -v sev-snp-measure >/dev/null; then
  python3 -m venv --system-site-packages "$work/venv"
  curl -fsSL -o "$work/sev.tgz" "https://files.pythonhosted.org/packages/source/s/sev-snp-measure/sev_snp_measure-${SEV_SNP_MEASURE_VERSION}.tar.gz"
  echo "$SEV_SNP_MEASURE_SHA256  $work/sev.tgz" | sha256sum -c -
  "$work/venv/bin/pip" install --quiet --no-deps --no-build-isolation "$work/sev.tgz"
  export PATH="$work/venv/bin:$PATH"
fi

# Split the UKI back into the three things QEMU's direct boot hashes: kernel, initrd, command line.
# (A UKI is a PE file; its sections are named .linux, .initrd, .cmdline.)
for s in linux initrd cmdline; do objcopy --dump-section ".$s=$work/$s" "$uki" /dev/null; done
cmdline="$(tr -d '\0' < "$work/cmdline")"
root_hash="$(sed -n 's/.*roothash=\([0-9a-f]\{64\}\).*/\1/p' <<<"$cmdline")"
[[ -n "$root_hash" ]] || { echo "the UKI's command line has no roothash=: the image is not verity-protected" >&2; exit 1; }

if [[ "$mode" == "direct-boot" ]]; then
  measurement="$(sev-snp-measure --mode snp --output-format hex --vcpus "$SNP_VCPUS" --vcpu-type "$SNP_VCPU_TYPE" \
    --ovmf "$ovmf" --kernel "$work/linux" --initrd "$work/initrd" --append "$cmdline")"
  key=snp_measurement; covers=true
else
  # Google's firmware only: no --kernel. --vmm-type gce is sev-snp-measure's setting for Google's launch layout.
  measurement="$(sev-snp-measure --mode snp --output-format hex --vcpus "$SNP_VCPUS" --vcpu-type "$SNP_VCPU_TYPE" \
    --vmm-type gce --ovmf "$ovmf")"
  key=gcp_firmware_measurement; covers=false
fi
[[ "$measurement" =~ ^[0-9a-f]{96}$ ]] || { echo "sev-snp-measure did not return 96 hex characters: $measurement" >&2; exit 1; }

# Expected TPM PCR 11 (systemd-stub's measurement of the UKI) for the vTPM route. Best effort: informational.
pcr11="unavailable"
if command -v /usr/lib/systemd/systemd-measure >/dev/null 2>&1 && objcopy --dump-section .osrel="$work/osrel" "$uki" /dev/null 2>/dev/null; then
  pcr11="$(/usr/lib/systemd/systemd-measure calculate --linux="$work/linux" --initrd="$work/initrd" --cmdline="$work/cmdline" \
    --osrel="$work/osrel" --bank=sha256 --json=short 2>/dev/null | sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p' || true)"
  [[ -n "$pcr11" ]] || pcr11="unavailable"
fi

# ---- measurement.json ----------------------------------------------------------------------------------------------------
sha() { sha256sum "$1" | cut -d' ' -f1; }
if [[ "$covers" == "true" ]]; then
  covers_text='["the OVMF firmware (by hash)", "the kernel, the initrd and the kernel command line (all inside the UKI), measured by the firmware through the SEV hash table", "the dm-verity root hash on that command line, which fixes every byte of the read-only root file system: the gateway, the model server, the systemd units, the gateway config (limits, API-key hashes), the model weights", "the number of vCPUs and their CPU model (the guest launch state)"]'
  not_text='["whether this code is safe or honest (it says which code runs)", "the firmware the host really loaded unless the host is one that launches with this exact OVMF and direct boot (a host that boots some other firmware gives a different number: that is a failed match, not a silent pass)", "TCB/firmware version of the chip (a separate floor the checker handles, Deferred D15/D17)", "the host or cloud operator being honest outside the guest (SEV-SNP protects guest memory, not availability)", "anything the guest reads from outside after boot: the network, and the time", "the key material made at boot: it is bound through REPORT_DATA, not through the measurement", "a Google Compute Engine VM: GCE does not boot this way, so a GCE report will not equal this value"]'
else
  covers_text='["Google'"'"'s SEV-SNP virtual firmware (by hash) and the vCPU launch state"]'
  not_text='["our kernel, UKI, disk, gateway, model server or model weights: none of them is in the SEV-SNP launch measurement on Google Compute Engine", "anything else in direct-boot mode'"'"'s not-covered list"]'
fi

cat > "$out" <<JSON
{
  "mode": "$mode",
  "$key": "$measurement",
  "covers_image": $covers,
  "vcpus": $SNP_VCPUS,
  "vcpu_type": "$SNP_VCPU_TYPE",
  "vmm_type": "$([[ "$mode" == "gcp" ]] && echo gce || echo qemu)",
  "ovmf_sha256": "$got_ovmf",
  "uki_sha256": "$(sha "$uki")",
  "kernel_sha256": "$(sha "$work/linux")",
  "initrd_sha256": "$(sha "$work/initrd")",
  "kernel_cmdline": "$(printf %s "$cmdline" | sed 's/"/\\"/g')",
  "verity_root_hash": "$root_hash",
  "tpm_pcr11_sha256": "$pcr11",
  "sev_snp_measure_version": "$SEV_SNP_MEASURE_VERSION",
  "inputs_lock_sha256": "$(sha "$here/inputs.lock")",
  "covers": $covers_text,
  "does_not_cover": $not_text
}
JSON
python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$out"   # the file must be valid JSON
echo "wrote $out"
