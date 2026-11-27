# variables.tf: everything the owner can set. Nothing here has a default that points at a real account or project.

variable "project_id" {
  description = "Google Cloud project that holds everything. No default on purpose: create a project for this and put its id here. Never point it at a project from another product."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a Google Cloud project id (6-30 lower-case letters, digits, hyphens)."
  }
}

variable "region" {
  description = "Region. AMD SEV-SNP on N2D is offered in us-central1 and europe-west4 (Google's supported-configurations page, checked 27 Nov 2026)."
  type        = string
  default     = "europe-west4"
}

variable "zone" {
  description = "Zone inside the region. SEV-SNP: us-central1-a/b/c or europe-west4-a/b/c. The GPU variant needs europe-west4-c, us-central1-a or us-east5-a."
  type        = string
  default     = "europe-west4-a"
}

variable "name" {
  description = "Prefix for every resource name."
  type        = string
  default     = "trust-gateway"
}

variable "acknowledge_gcp_measures_firmware_only" {
  description = <<-EOT
    Must be set to true. On Google Compute Engine the SEV-SNP launch measurement covers Google's firmware, not our
    kernel, disk or model (gateway/image/README.md, "Where the measurement is meaningful"). The evidence checker pins a
    measurement that covers the image, so a report from this machine will NOT match it until the vTPM route (Deferred
    D66) is built. Setting true says you have read that and want the machine anyway (for load and cost tests, not for
    a verified customer).
  EOT
  type        = bool

  validation {
    condition     = var.acknowledge_gcp_measures_firmware_only == true
    error_message = "Set acknowledge_gcp_measures_firmware_only = true after reading gateway/deploy/README.md, section 'Read this first'."
  }
}

variable "image_gcs_uri" {
  description = "gs:// address of the image tarball (trust-gateway-gcp.tar.gz from the release, reassembled from its parts, uploaded to a bucket in this project)."
  type        = string

  validation {
    condition     = can(regex("^gs://[^/]+/.+\\.tar\\.gz$", var.image_gcs_uri))
    error_message = "image_gcs_uri must look like gs://bucket/trust-gateway-gcp.tar.gz."
  }
}

variable "image_version" {
  description = "Release tag the image came from (for example gateway-v0.1.0). Used in the image name and as a label, so a new release makes a new image and replaces the machine."
  type        = string
}

variable "machine_type" {
  description = "CPU machine type for the SEV-SNP variant. N2D is the only series with SEV-SNP. n2d-standard-4 (4 vCPU, 16 GB) fits the 4-billion-parameter model; the vCPU count is also part of the launch measurement (inputs.lock SNP_VCPUS)."
  type        = string
  default     = "n2d-standard-4"
}

variable "boot_disk_gb" {
  description = "Boot disk size in GB. The image is about 4 GB; the disk must be at least as large as the image."
  type        = number
  default     = 20
}

variable "allowed_source_ranges" {
  description = "Who may reach port 443. Open to the internet by default because API clients come from anywhere; the gateway refuses calls without a valid key and every chat is sealed. Narrow it for a private pilot."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "enable_gpu_variant" {
  description = <<-EOT
    Off by default. When true, the machine is a confidential GPU machine (a3-highgpu-1g, one NVIDIA H100) instead of
    the CPU machine. COST: about ten times the CPU machine (see README.md), and it is Spot only. NOT ATTESTABLE TODAY:
    Google's confidential GPU runs on Intel TDX, not AMD SEV-SNP, and neither the gateway (SEV-SNP reports) nor the
    checker reads TDX evidence or NVIDIA GPU evidence yet (Deferred D32). It exists so the machine shape is written
    down; do not enable it for customers.
  EOT
  type        = bool
  default     = false
}

variable "gpu_machine_type" {
  description = "Machine type used when enable_gpu_variant is true. Google offers confidential GPU only on a3-highgpu-1g."
  type        = string
  default     = "a3-highgpu-1g"
}
