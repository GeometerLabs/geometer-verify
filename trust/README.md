# Geometer Trust: the open parts

Geometer Trust lets an app keep its users' data and AI chats private, even from the people who run the app, and gives a receipt that shows what was protected and what was not. This folder holds the two parts of Trust that you can read, build and check yourself, because a promise about privacy is only worth something if you do not have to take the maker's word for it.

| Folder | What it is |
|---|---|
| [`verifier/`](verifier/) | **The evidence checker.** `trust-verify` (a command line program) and a WebAssembly build of the same code that runs inside the Trust package in a browser. It decides, offline, whether a server's hardware evidence (AMD SEV-SNP, and Intel TDX in the command line) proves that the server runs exactly the code you expect, checks that the code was published by a signed release, and checks Trust receipt files. |
| [`gateway/`](gateway/) | **The sealed AI gateway.** The program, the reproducible machine image and the Terraform that run Geometer's own Sealed AI server inside a confidential virtual machine. Its releases are signed here, so anyone can rebuild the image and compare the launch measurement the checker accepts. |
| [`vectors/`](vectors/) | Shared test vectors that the checker's tests read (Vault records, receipts and the sealed-chat protocol). |

Everything here is licensed under Apache-2.0 (the `LICENSE` file at the root of this repository; third-party notices in `verifier/NOTICE` and `gateway/NOTICE`). The Trust package itself (`@geometer/trust`, the code an app imports) is not in this folder.

## Build and check

You need the Rust toolchain that `verifier/rust-toolchain.toml` names (rustup installs it for you). The checker reuses the public pack-format crates from this repository's [`agents/crates/`](../agents/crates/), so check out the whole repository, not only this folder.

```sh
# the checker: build, then run every test
cd trust/verifier
cargo build --release --locked -p trust-verify
cargo test --locked --workspace

# the gateway: the tests, then the end-to-end test with the fake hardware module
cd ../gateway
cargo test --locked
cargo test --locked --features fake-tsm
```

The `fake-tsm` feature signs a test report with a throwaway key chain from `gateway/testpki/`. It is for tests and for trying the gateway on a machine with no confidential-computing hardware; the gateway refuses to compile it into a release build.

## How a release is checked

The gateway image is built twice by `.github/workflows/gateway-release.yml` on a tag named `gateway-vX.Y.Z`; the build fails unless both builds give identical bytes. The workflow computes the SEV-SNP launch measurement and signs a statement of it with Sigstore, logged in the public Rekor transparency log. The checker accepts a measurement only from a signature made by that workflow file of this repository on a `gateway-v*` tag (it also refuses a signature from any other workflow or tag, including this repository's other products). The verifier has its own, separate releases.

## Read more

The guides for each part of Trust, the receipt format and the badge are at <https://docs.geometer.dev/trust/>.

To report a vulnerability, see the `SECURITY.md` file at the root of this repository.

## Exported

This folder is exported from Geometer's own development repository; `EXPORTED_FROM` names the commit it was exported from. Please open issues and pull requests here; changes are applied to the source and flow back out on the next export.
