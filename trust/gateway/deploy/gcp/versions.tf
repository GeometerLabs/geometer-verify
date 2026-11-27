# versions.tf: Terraform and provider pins for the sealed gateway's Google Cloud setup (same layout idea as the
# owner's other infrastructure repository, smaller: one environment, no modules, because there is one machine).
terraform {
  required_version = ">= 1.6.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
  }
}

# All resources go in the project named by var.project_id, which has no default (see variables.tf).
provider "google" {
  project = var.project_id
  region  = var.region
  zone    = var.zone
}
