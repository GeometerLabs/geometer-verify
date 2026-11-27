# main.tf: the sealed gateway on one Google Compute Engine confidential VM.
#
# What it makes: a dedicated network (nothing else is in it), a firewall that admits only TCP 443, one static IP,
# a service account with no permissions, the image, and the VM. What it deliberately does not make: a load
# balancer (it would end TLS outside the machine and break the binding between the TLS key and the hardware
# report), a log sink or any agent that ships data out, any SSH path, or any bucket.
# NOTHING HAS BEEN APPLIED. Read gateway/deploy/README.md first.

locals {
  # The CPU variant is AMD SEV-SNP. The GPU variant is Intel TDX (Google's only confidential GPU). See variables.tf.
  machine_type = var.enable_gpu_variant ? var.gpu_machine_type : var.machine_type
  cc_type      = var.enable_gpu_variant ? "TDX" : "SEV_SNP"
  # The GPU machine is offered as Spot (or flex-start) only. Spot can be taken away at any time: fine for a test.
  use_spot = var.enable_gpu_variant
  labels = {
    app     = "trust-gateway"
    release = replace(lower(var.image_version), "/[^a-z0-9_-]/", "-")
  }
}

# ---- Network: one VPC and one subnet that only this machine uses --------------------------------------------------

resource "google_compute_network" "gateway" {
  name                    = "${var.name}-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "gateway" {
  name                     = "${var.name}-subnet"
  region                   = var.region
  network                  = google_compute_network.gateway.id
  ip_cidr_range            = "10.20.0.0/28"
  private_ip_google_access = false
}

# Only HTTPS in. There is no rule for 22 (SSH) or anything else, and the default "deny all ingress" does the rest.
resource "google_compute_firewall" "https_in" {
  name          = "${var.name}-https-in"
  network       = google_compute_network.gateway.name
  direction     = "INGRESS"
  source_ranges = var.allowed_source_ranges
  target_tags   = [var.name]

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

# Nothing leaves the machine except answers to connections made to it. The model server cannot call out in any case
# (its unit allows loopback only), and the gateway only answers. This rule makes the network say the same.
resource "google_compute_firewall" "deny_egress" {
  name               = "${var.name}-deny-egress"
  network            = google_compute_network.gateway.name
  direction          = "EGRESS"
  priority           = 65000
  destination_ranges = ["0.0.0.0/0"]
  target_tags        = [var.name]

  deny {
    protocol = "all"
  }
}

# Established connections (the answers) are allowed back by GCP's stateful firewall; no explicit allow is needed.

resource "google_compute_address" "gateway" {
  name         = "${var.name}-ip"
  region       = var.region
  address_type = "EXTERNAL"
}

# ---- Identity: a service account that can do nothing ---------------------------------------------------------------

resource "google_service_account" "gateway" {
  account_id   = "${var.name}-vm"
  display_name = "Sealed gateway VM (no roles on purpose)"
}

# There is deliberately no google_project_iam_member for this account. Logs leave by the serial port (below), which
# needs no permission, so the machine holds no credential that could read or write anything in the project.

# ---- Image: the release tarball, imported as a Compute Engine image -----------------------------------------------

resource "google_compute_image" "gateway" {
  name        = "${var.name}-${local.labels.release}"
  description = "Sealed gateway ${var.image_version} (built by .github/workflows/gateway-release.yml)"
  family      = "${var.name}-image"
  labels      = local.labels

  raw_disk {
    source = var.image_gcs_uri
  }

  # SEV_SNP_CAPABLE: allows the SEV-SNP confidential type. UEFI_COMPATIBLE: the image boots with UEFI (it holds an ESP
  # with a Unified Kernel Image). GVNIC: the network card type Confidential VMs use.
  guest_os_features { type = "SEV_SNP_CAPABLE" }
  guest_os_features { type = "UEFI_COMPATIBLE" }
  guest_os_features { type = "GVNIC" }
  guest_os_features { type = "TDX_CAPABLE" }
}

# ---- The machine ----------------------------------------------------------------------------------------------------

resource "google_compute_instance" "gateway" {
  name         = "${var.name}-${local.labels.release}"
  machine_type = local.machine_type
  zone         = var.zone
  tags         = [var.name]
  labels       = local.labels

  # SEV-SNP exists on AMD Milan and newer; N2D's Milan platform is what Google lists for it.
  min_cpu_platform = var.enable_gpu_variant ? null : "AMD Milan"

  confidential_instance_config {
    enable_confidential_compute = true
    confidential_instance_type  = local.cc_type
  }

  boot_disk {
    initialize_params {
      image = google_compute_image.gateway.self_link
      size  = var.boot_disk_gb
      type  = "pd-balanced"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.gateway.id
    nic_type   = "GVNIC"

    # The static address: the gateway's public face. (HTTPS to this address; the gateway's own certificate is
    # self-signed and bound to the hardware report, see README.md.)
    access_config {
      nat_ip = google_compute_address.gateway.address
    }
  }

  # Confidential VMs cannot live-migrate: a host event stops the machine, and it restarts (a restart makes new
  # keys and a new report, and clients simply verify again).
  scheduling {
    on_host_maintenance = "TERMINATE"
    automatic_restart   = !local.use_spot
    preemptible         = local.use_spot
    provisioning_model  = local.use_spot ? "SPOT" : "STANDARD"
    # Spot machines need this set to stop (not delete) when taken away.
    instance_termination_action = local.use_spot ? "STOP" : null
  }

  # Secure Boot off: our Unified Kernel Image is not signed with a key Google's firmware knows. The vTPM and integrity
  # monitoring stay on (they record what booted; the vTPM route in Deferred D66 uses them).
  shielded_instance_config {
    enable_secure_boot          = false
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  service_account {
    email  = google_service_account.gateway.email
    scopes = []
  }

  metadata = {
    # No SSH of any kind: OS Login (the IAM-based SSH path) off, project-wide SSH keys blocked, interactive serial
    # console off (the image also has no login on it).
    "enable-oslogin"         = "FALSE"
    "block-project-ssh-keys" = "TRUE"
    "serial-port-enable"     = "FALSE"
    # Serial-port LOGGING is a different switch from the interactive console: it copies what the machine writes to
    # its serial port into Cloud Logging. The image writes only the gateway's usage lines there (key label, model,
    # token counts, status; never a prompt, an answer or a key): trust-gateway-usage-log.service.
    "serial-port-logging-enable" = "TRUE"
  }
}
