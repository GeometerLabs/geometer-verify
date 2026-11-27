# Deploying the sealed gateway (Google Cloud)

Terraform for one confidential VM that runs the gateway image ([../image/README.md](../image/README.md)). **Nothing here has been applied.** The owner's rule: the code is written now, the services are enabled later. All of it goes in one Google Cloud project made for this; `project_id` has no default.

## Read this first: Google's measurement does not cover our image

On Google Compute Engine the SEV-SNP launch measurement covers Google's firmware, not our kernel, disk or model. A report from this machine therefore **will not match** the measurement the release workflow signs (which covers the image), and the evidence checker will refuse it. Details and sources: [../image/README.md, "Google Compute Engine"](../image/README.md). The fix (a vTPM-bound quote, or a host that direct-boots the image) is Deferred D66. Until then this Terraform is for cost, load and plumbing tests. Terraform enforces the reading: `acknowledge_gcp_measures_firmware_only` must be set to `true`.

Also: Google's confidential **GPU** (a3-highgpu-1g, H100) uses Intel TDX, not SEV-SNP. The gateway and checker read only SEV-SNP reports, and nothing reads NVIDIA GPU evidence (Deferred D32), so the GPU variant cannot be attested. It is in the code (off by default) so the shape is written down.

## What it makes

A VPC and a /28 subnet used by nothing else; a firewall admitting only TCP 443 (default `0.0.0.0/0`, narrow it with `allowed_source_ranges`) and a rule denying all egress; one static IP; a service account with **no roles** (no `google_project_iam_member` exists in the code); the image from your bucket; one `n2d-standard-4` VM with `confidential_instance_type = "SEV_SNP"`, `min_cpu_platform = "AMD Milan"`, Secure Boot off (our UKI is unsigned), vTPM and integrity monitoring on, OS Login off, project SSH keys blocked, interactive serial console off, no external disks.

Design choices, each for a reason:

- **No load balancer.** A TLS-terminating balancer would end TLS outside the machine; the gateway then runs in `tls.mode = "external"` and the hardware report no longer binds the connection's key. With the machine exposed directly, the gateway terminates TLS itself and a client can pin the certificate's key hash to REPORT_DATA. (The sealed chat body is end-to-end either way.) The price: a self-signed certificate, so browsers need the SDK's pinning rather than WebPKI, and no DDoS or WAF layer in front.
- **No ssh, no log agent, no roles.** Usage lines (key label, model, token counts, status, signed fingerprints; never bodies) go to the serial port and Google's **serial port logging** copies them into Cloud Logging: `serial-port-logging-enable=TRUE` while `serial-port-enable=FALSE` (the interactive console). The kernel's boot messages go the same way. Filter: the `usage_log_filter` output.
- **No egress.** The model server's own unit allows loopback only; the firewall says the same for the whole machine. (Google's metadata server is outside VPC firewall rules and still reachable for time and DHCP.)

## Your steps when you enable it

1. In your Google Cloud account, create a project for the gateway (new project id; billing attached). Do not reuse a project from another product.
2. Enable APIs: `gcloud services enable compute.googleapis.com --project PROJECT`.
3. Build or download a release: from the release page (public repo `GeometerLabs/geometer-verify`, tags `gateway-v*`, once it exists and the workflow has run), download the `trust-gateway-gcp.tar.gz.part-*` files, `cat` them into `trust-gateway-gcp.tar.gz`, check `SHA256SUMS` and the Sigstore bundle with the checker.
4. Create a bucket in the project and upload: `gcloud storage cp trust-gateway-gcp.tar.gz gs://BUCKET/`.
5. `cd gateway/deploy/gcp && cp terraform.tfvars.example terraform.tfvars`, fill in `project_id`, `image_gcs_uri`, `image_version`, and set the acknowledgement after reading the section above.
6. `terraform init && terraform plan` (read it) `&& terraform apply`.
7. Take `gateway_url` from the output and use it in the app: `sealedRoute({ provider: "geometer", baseURL: "<gateway_url>" })`.
8. Give each customer an API key whose SHA-256 is in `gateway/image/keys.toml` of the release they run (a new key is a new release).

## Teardown

```sh
cd gateway/deploy/gcp && terraform destroy
# the image tarball bucket is yours to delete: gcloud storage rm -r gs://BUCKET
# or delete everything at once: gcloud projects delete PROJECT
```

## Monthly cost (estimate; check the calculator before applying)

| Setup | Compute | Other | About per month, always on |
|---|---|---|---|
| CPU, `n2d-standard-4` (4 vCPU, 16 GB), us-central1 | about $0.169 per hour on demand, about $123 for a 730-hour month (third-party price trackers: [cloudprice.net](https://cloudprice.net/gcp/compute/instances/n2d-standard-4), [Holori](https://calculator.holori.com/gcp/vm/n2d-standard-4)) | Confidential VM surcharge per vCPU/GB (Google's [Confidential VM pricing](https://cloud.google.com/confidential-computing/confidential-vm/pricing); I could not read the figure, so it is **not** included), 20 GB balanced disk about $2, static IP about $4 | **about $130 to $160** |
| CPU, europe-west4 | same shape, a few percent higher | same | about $135 to $170 |
| GPU variant, `a3-highgpu-1g` (1 x H100), Spot only | not priced here: the prices I found were not authoritative. Expect on the order of $10 per hour on demand and a fraction of that Spot, so **thousands of dollars a month if left on** | same | do not leave it running; see [Google GPU pricing](https://cloud.google.com/compute/gpus-pricing) |

A machine you stop (not delete) pays only for its disk and address. The sources are third-party for the VM rate and Google's pages for the rest; the surcharge and the GPU rate are the two numbers to confirm in the [pricing calculator](https://cloud.google.com/products/calculator) before applying. Sizing note: a 4B-parameter model on 4 CPU cores answers a few tokens per second per call; `limits.max_concurrent` is 8.

## Validation done without a cloud account

`terraform fmt -check`, `terraform init -backend=false`, `terraform validate` (these call no Google API and need no credentials). `terraform plan` needs credentials and was not run.
