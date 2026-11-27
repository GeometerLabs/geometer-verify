# The sealed gateway image

The machine image that runs `trust-gateway` and its model server, built so that the hardware can sign a statement about exactly what is in it. Deployment: [../deploy/README.md](../deploy/README.md). Status: **written, not run.** `build.sh` and `measure.sh` need Linux and Docker and could not be run on the Mac they were written on; the first real build is the first test.

## What is in the image

| Part | How it is made | Pinned by |
|---|---|---|
| Debian 13 (trixie), minimal, kernel `linux-image-amd64` (6.12 line, has the `sev-guest` driver and configfs-tsm) | mkosi from `mkosi.conf` | one `snapshot.debian.org` timestamp for every package (`DEBIAN_SNAPSHOT`) |
| `trust-gateway` | `cargo build --release --locked` in a Rust container (`Dockerfile.builder`, target `gateway`) | the Rust image digest, `Cargo.lock` |
| `llama-server` (llama.cpp, CPU, static) | cmake in a container (target `llama`) | the source tarball SHA-256 and the commit |
| model weights (Qwen3-4B Q4_K_M, Apache-2.0, 2.5 GB) | downloaded by `build.sh` | SHA-256 (build fails on any other bytes) |
| `/etc/trust-gateway/gateway.toml` | `gateway.base.toml` + `keys.toml` (API-key hashes only) | it is inside the root file system, so by the verity hash |
| three systemd units | `mkosi.extra/etc/systemd/system/` | same |

The builder tools (mkosi at a commit, `sev-snp-measure` 0.0.13 by SHA-256, Debian by digest) are in `inputs.lock`. A value that says `PENDING` makes the scripts stop. Nothing is guessed.

What is **not** in it: no ssh (the build refuses if `openssh-*` is installed), no login on any console (getty, logind and the debug shell are masked, every account has `nologin`, root is locked), no package manager state, no network tools except `curl` for a local health check, no writable disk (the root is erofs under dm-verity; `/var` is a RAM disk that is empty at every boot; the journal is RAM only), no cloud agent and no service account permissions. The model server may only talk to loopback (`IPAddressDeny=any` in its unit) and does not log requests.

## Boot chain

`UKI (kernel + initrd + command line)` on the EFI partition → the command line carries `roothash=<64 hex>` → the initrd sets up dm-verity on the root partition and refuses a block that does not match the tree → read-only root → `llama-server` (loopback :8000) → `trust-gateway` (waits for `/health`; binds 443; asks the chip for a report with REPORT_DATA = SHA-256(TLS key) ‖ HPKE key; exits if it cannot). A third unit copies only the gateway's usage lines (`"event":"chat"|"refused"|"decision"`) to the serial port.

## Build and measure

```sh
gateway/image/build.sh              # Linux + Docker. Writes build/out/trust-gateway.{raw,efi,vmlinuz,initrd}, trust-gateway-gcp.tar.gz, SHA256SUMS
gateway/image/measure.sh --mode direct-boot --ovmf path/to/AmdSev-OVMF.fd   # writes build/out/measurement.json
```

Reproducibility is **intended and not yet shown**: fixed `SourceDateEpoch`, fixed seed, one Debian snapshot, no CPU-specific compiler flags, path-prefix remapping, `gzip -n`. The release workflow builds twice and fails if any hash differs; until it has run, treat reproducibility as a claim to test. Likely first failures are listed under "Known gaps".

## What the launch measurement covers

AMD's chip hashes the guest's initial memory into a 48-byte `MEASUREMENT` before the guest runs and signs it in the attestation report (SEV-SNP firmware ABI). What goes into that hash depends on **who launches the guest**. Two cases:

### Direct boot (a host that boots the guest with an AmdSev OVMF and `-kernel/-initrd/-append`): meaningful

`sev-snp-measure --mode snp` reproduces the number from the OVMF file, the kernel, the initrd, the command line, the vCPU count and the CPU model. `measure.sh --mode direct-boot` cuts the three parts out of our UKI (`.linux`, `.initrd`, `.cmdline`) and feeds them in. The OVMF hashes kernel, initrd and command line before using them (the SEV "hashes table"), and the chip measures that table. Because the command line holds the dm-verity root hash, the number fixes: the firmware, the kernel, the initrd, the **root hash and therefore every byte of the root file system**: the gateway, the model server, the units, the config (limits, API-key hashes), the model weights. A different weight file, a different limit or one more API key is a different measurement.

It does **not** cover: whether the code is safe or honest (only which code runs); that the host loaded this exact firmware unless the number matches (a mismatch is the failure, not a silent pass); the chip's firmware level (a separate floor, Deferred D15/D17); the host's honesty about availability (a host can stop the machine; SEV-SNP does not stop that); the network and the clock after boot; and the keys made at boot (they are tied to the hardware report through REPORT_DATA, not through the measurement). The UKI file as a whole is *not* what the hash covers (the ESP partition holding it is outside the measured launch state in direct boot; its three parts are what is hashed).

Where to run it: a host we control or rent with AMD EPYC (Milan or newer) bare metal, SEV-SNP enabled in the BIOS, a recent host kernel and QEMU with SNP support. No such host is chosen or tested. The OVMF is then ours to build and pin (the AMDESE/AMDSEV tree builds the right one; `OVMF_SHA256` in `inputs.lock` stays `PENDING` until it exists).

### Google Compute Engine: the measurement does **not** cover our image

Google's confidential VMs boot Google's own virtual firmware from the disk. Google's documentation says the SHA-384 `MEASUREMENT` covers "the initial launch state (including the virtual firmware)" taken before the UEFI runs; bootloader, kernel and userspace are measured separately into the Shielded VM vTPM's PCRs, and using the vTPM is optional on SEV-SNP ([Google: remote attestation overview](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/attestation-overview)). Google publishes signed "launch endorsements" for that firmware (golden measurements, looked up by the measurement value; [google/gce-tcb-verifier](https://github.com/google/gce-tcb-verifier); root certificate `https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt`) and its firmware is not user-supplied. So on GCE:

- The report's `MEASUREMENT` is Google's firmware: **identical for every image**. Pinning it in a release would let any VM pass.
- Our UKI, verity hash, gateway and model appear only in the **vTPM** PCRs (systemd-stub measures the UKI into PCR 11; the firmware measures into PCR 4).
- Binding the vTPM to the chip's report (the chip's report names the vTPM attestation key in REPORT_DATA; the vTPM then quotes PCR 11) is a different protocol from what the gateway and checker implement today. **It is not built: Deferred D66.** It needs the gateway to produce a vTPM quote and the checker to verify it.

`measure.sh --mode gcp` exists to say this in a file: it computes Google's firmware measurement with `sev-snp-measure --vmm-type gce` from Google's published firmware, writes it as `gcp_firmware_measurement` with `covers_image: false`, and adds the UKI's expected PCR 11 (best effort, informational). The release workflow only ever signs a `direct-boot` measurement. Consequence: **a machine started from `deploy/gcp` produces a report whose measurement will not equal the signed one, so the checker will refuse it.** That is the safe failure. The Terraform exists, with an acknowledgement switch, for cost and load tests and for the day D66 is done.

Whether a GCE guest can request a report with its own REPORT_DATA through `/dev/sev-guest` and configfs-tsm is not stated in Google's overview. Google's supported-configurations page says Debian 12 lacks attestation support for want of the `sev-guest` driver package; trixie's 6.12 kernel has it. To be confirmed on the first run.

## Known gaps (first things to check when the build first runs)

- mkosi's exact option names at v27.1 (`Bootloader=uki`, `Verity=yes`, `SplitArtifacts=uki,kernel,initrd`) and the names of the split output files were written from documentation, not run; `build.sh` fails at `sha256sum` if the names differ.
- The snapshot mirror and Debian's security repository: mkosi may still want `security.debian.org`, which would break the one-snapshot rule; set `--security-mirror` or drop it if so.
- GitHub archive tarballs are not promised byte-stable; `LLAMA_CPP_SHA256` fails closed if they change.
- `kernel_cmdline` that mkosi writes into the UKI may carry extra items (the root device, verity options); `measure.sh` measures whatever the UKI holds, so that is right by construction.
- `modules-load.d` lists `sev-guest` and `tsm`; if a module name is wrong the gateway fails at start (it refuses to run without a report).
- The serial-port copy of usage lines relies on the gateway's log events being `chat`, `refused`, `decision` (true in `gateway/src/log.rs` today). The kernel's own boot messages also go to the serial port (no user content).
- Usage counters live on a RAM disk: a reboot resets them. Monthly caps are therefore soft; the persistent version needs a sealed disk (not built).
