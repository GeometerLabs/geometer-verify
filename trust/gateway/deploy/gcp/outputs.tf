# outputs.tf: what the owner needs after `terraform apply`.

output "gateway_url" {
  description = "Where the sealed route points: sealedRoute({ provider: \"geometer\", baseURL }) takes this."
  value       = "https://${google_compute_address.gateway.address}"
}

output "gateway_ip" {
  description = "The static address. Point a DNS name at it if you want a name (the gateway's certificate is self-signed and pinned through the hardware report, so a name is optional)."
  value       = google_compute_address.gateway.address
}

output "machine_type" {
  description = "What was created (check it against the cost table in the README)."
  value       = local.machine_type
}

output "confidential_type" {
  description = "SEV_SNP for the CPU machine, TDX for the GPU variant."
  value       = local.cc_type
}

output "usage_log_filter" {
  description = "Paste into Logs Explorer to see the gateway's usage lines (serial port logging)."
  value       = "resource.type=\"gce_instance\" AND log_id(\"serialconsole.googleapis.com/serial_port_1_output\") AND textPayload:\"\\\"event\\\"\""
}
