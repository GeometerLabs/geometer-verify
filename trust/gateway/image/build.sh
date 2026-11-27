#!/usr/bin/env bash
# build.sh: builds the sealed gateway image from the pinned inputs in inputs.lock. LINUX ONLY (Docker with a
# privileged container; mkosi needs loop devices and namespaces). It cannot run on a Mac: it will run in CI
# (.github/workflows/gateway-release.yml in the public geometer-verify repository) or on a Linux machine. Untested as of this commit: see README.md.
#
# Usage:  trust/gateway/image/build.sh [OUT_DIR]       (default OUT_DIR=<this folder>/build)
# Output: OUT_DIR/out/trust-gateway.raw          the disk image (ESP with the UKI + verity root + hash tree)
#         OUT_DIR/out/trust-gateway.efi          the Unified Kernel Image (kernel + initrd + command line)
#         OUT_DIR/out/trust-gateway.vmlinuz, .initrd   the same kernel and initrd as separate files
#         OUT_DIR/out/trust-gateway-gcp.tar.gz   disk.raw in the form Google Compute Engine imports
#         OUT_DIR/out/SHA256SUMS                 hashes of all of the above
# Build twice into two directories and compare SHA256SUMS to check reproducibility (the workflow does this).
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "build.sh needs Linux (mkosi uses loop devices and namespaces). Run it in CI or on a Linux machine." >&2
  exit 2
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
gateway_dir="$(cd "$here/.." && pwd)"
out="$(realpath -m "${1:-$here/build}")"
# shellcheck source=inputs.lock
source "$here/inputs.lock"

# Fail closed: a value still saying PENDING in a build input is a missing pin, not a default.
for v in DEBIAN_IMAGE RUST_IMAGE DEBIAN_SNAPSHOT MKOSI_COMMIT LLAMA_CPP_SHA256 MODEL_URL MODEL_SHA256; do
  if [[ -z "${!v}" || "${!v}" == *PENDING* ]]; then echo "inputs.lock: $v is not pinned" >&2; exit 2; fi
done

# The build context: only what the gateway's build reads, copied (without target/ and build output) into one directory
# laid out like the repository, so the gateway's relative path dependencies (../verifier, and in the public
# geometer-verify repository ../../agents/crates for the pack-format crates) resolve the same way inside the container.
# This script lives in `<product>/gateway/image/` in either layout: trust/gateway/image/ in geometer-verify, gateway/image/ in the private repository.
repo_root="$(git -C "$gateway_dir" rev-parse --show-toplevel)"
gateway_rel="${gateway_dir#"$repo_root"/}"
product_rel="$(dirname "$gateway_rel")"          # "trust" or "."
paths=("$gateway_rel" "$product_rel/verifier")
[[ -d "$repo_root/agents" ]] && paths+=("agents")
ctx_exclude=(--exclude=target --exclude="$gateway_rel/image/build" --exclude=.git)
   # same value as mkosi.conf: archives and file times must not depend on today
mkdir -p "$out/stage" "$out/out" "$out/cache"
rm -rf "$out/context" && mkdir -p "$out/context"
( cd "$repo_root" && tar "${ctx_exclude[@]}" -cf - "${paths[@]}" ) | tar -C "$out/context" -xf -
repo="$out/context"
common_gateway=(--build-arg "GATEWAY_REL=$gateway_rel")

# 1. The two programs, each built in its own pinned container. `--output` copies only the final files out.
common=(--build-arg "DEBIAN_IMAGE=$DEBIAN_IMAGE" --build-arg "RUST_IMAGE=$RUST_IMAGE" --build-arg "DEBIAN_SNAPSHOT=$DEBIAN_SNAPSHOT"
        --build-arg "LLAMA_CPP_TAG=$LLAMA_CPP_TAG" --build-arg "LLAMA_CPP_SHA256=$LLAMA_CPP_SHA256"
        --build-arg "MKOSI_REPO=$MKOSI_REPO" --build-arg "MKOSI_COMMIT=$MKOSI_COMMIT"
        -f "$here/Dockerfile.builder")
docker build "${common[@]}" --target llama   --output "type=local,dest=$out/stage" "$repo"
docker build "${common[@]}" "${common_gateway[@]}" --target gateway --output "type=local,dest=$out/stage" "$repo"

# 2. The model weights: download once, accept only the pinned hash.
model="$out/cache/model.gguf"
if [[ ! -f "$model" ]] || ! echo "$MODEL_SHA256  $model" | sha256sum -c --status -; then
  curl -fL --retry 3 -o "$model" "$MODEL_URL"
fi
echo "$MODEL_SHA256  $model" | sha256sum -c -
mkdir -p "$out/stage/usr/share/trust-gateway"
cp "$model" "$out/stage/usr/share/trust-gateway/model.gguf"

# 3. The gateway's config: the base file plus the API-key hashes. Hashes only, nothing secret.
mkdir -p "$out/stage/etc/trust-gateway"
cat "$here/gateway.base.toml" "$here/keys.toml" > "$out/stage/etc/trust-gateway/gateway.toml"
# Normalise modes and times so the bytes do not depend on who ran the build.
chmod 0755 "$out/stage/usr/bin/"*
chmod 0644 "$out/stage/etc/trust-gateway/gateway.toml" "$out/stage/usr/share/trust-gateway/model.gguf"
find "$out/stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

# 4. mkosi, in the pinned builder container. --privileged because mkosi makes loop devices and mounts.
rm -rf "$out/context"   # not needed past the two program builds; keeps $out small and out of the mkosi mount
mkdir -p "$out/emptyctx"  # the mkosi target copies nothing from the context
docker build "${common[@]}" --target mkosi -t trust-gateway-mkosi:build "$out/emptyctx"
docker run --rm --privileged -e SOURCE_DATE_EPOCH -v "$here:/image" -v "$out:/work" trust-gateway-mkosi:build \
  --directory /image --force \
  --mirror "https://snapshot.debian.org/archive/debian/$DEBIAN_SNAPSHOT/" \
  --extra-tree /work/stage:/ \
  --output-directory /work/out \
  --workspace-dir /work/mkosi-workspace --cache-dir /work/mkosi-cache \
  build
rm -rf "$out/mkosi-workspace"
docker run --rm -v "$out:/work" "$DEBIAN_IMAGE" chown -R "$(id -u):$(id -g)" /work

# 5. Google Compute Engine's import format: a tar.gz holding exactly `disk.raw`, size a whole number of GiB.
cd "$out/out"
cp trust-gateway.raw disk.raw
truncate --size=%1GiB disk.raw   # GNU truncate: round up to a whole GiB
# oldgnu + sparse is what Google documents; fixed owner/mtime and `gzip -n` (no name or time) keep it reproducible.
tar --format=oldgnu -S --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -cf - disk.raw | gzip -n -9 > trust-gateway-gcp.tar.gz
rm disk.raw

# 6. Hashes of everything a user or the workflow may need.
sha256sum trust-gateway.raw trust-gateway.efi trust-gateway.vmlinuz trust-gateway.initrd trust-gateway-gcp.tar.gz > SHA256SUMS
cat SHA256SUMS
