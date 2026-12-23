output "vm_ip" {
  description = "IPv4 address of the NETMapper VM, as Prism Central reports it. Empty when the subnet has no IPAM and AHV has not seen the address yet: read it from the VM console, or run terraform refresh later."
  value       = local.vm_ip
}

output "url" {
  description = "URL of NETMapper: https://<domain_name> with the HTTPS overlay, else plain http://<vm_ip> (login over plain HTTP needs cookie_secure = false)."
  value       = local.https ? "https://${var.domain_name}" : (local.vm_ip != "" ? "http://${local.vm_ip}" : "http://<vm_ip>")
}

output "setup_code_command" {
  description = "Run on the VM (sudo) after cloud-init finishes: prints the one-time setup code for the first-setup page."
  value       = "sudo cloud-init status --wait && sudo sh -c 'cd /opt/netmapper && docker compose logs backend' | grep 'SETUP CODE'"
}

output "vm_uuid" {
  description = "UUID of the VM in Prism Central."
  value       = nutanix_virtual_machine.main.id
}
