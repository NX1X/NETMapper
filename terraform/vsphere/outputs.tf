output "backend_vm_ip" {
  description = "IP address of the netmapper-backend VM (assigned by DHCP or vSphere customization)."
  value       = vsphere_virtual_machine.backend.default_ip_address
}

output "frontend_vm_ip" {
  description = "IP address of the netmapper-frontend VM. Point your DNS / browser here."
  value       = vsphere_virtual_machine.frontend.default_ip_address
}

output "postgres_vm_ip" {
  description = "IP address of the netmapper-postgres VM. Use this IP in the backend DATABASE_URL."
  value       = vsphere_virtual_machine.postgres.default_ip_address
}

output "cloudinit_ssh_command_per_vm" {
  description = "SSH commands to connect to each VM once cloud-init has finished. Replace 'netmapper' with the user from your template if different."
  value = {
    backend  = "ssh netmapper@${vsphere_virtual_machine.backend.default_ip_address}"
    frontend = "ssh netmapper@${vsphere_virtual_machine.frontend.default_ip_address}"
    postgres = "ssh netmapper@${vsphere_virtual_machine.postgres.default_ip_address}"
  }
}

output "post_apply_checklist" {
  description = "Manual steps required after terraform apply."
  value       = <<-EOT
    1. Wait for cloud-init to complete on each VM (~3-5 minutes):
         ssh netmapper@<vm-ip> 'sudo cloud-init status --wait'

    2. Put the postgres VM IP and the frontend VM IP into the backend env
       file. The frontend IP is the only proxy whose X-Forwarded-For the
       backend trusts (NETMAPPER_FORWARDED_ALLOW_IPS):
         ssh netmapper@${vsphere_virtual_machine.backend.default_ip_address}
         sudo sed -i -e 's/POSTGRES_IP_PLACEHOLDER/${vsphere_virtual_machine.postgres.default_ip_address}/g' -e 's/FRONTEND_IP_PLACEHOLDER/${vsphere_virtual_machine.frontend.default_ip_address}/g' /etc/netmapper/backend.env
         sudo systemctl restart netmapper-backend

    3. Put the backend VM IP into the frontend env file, then start the
       frontend (it maps the host name `backend` to this IP):
         ssh netmapper@${vsphere_virtual_machine.frontend.default_ip_address}
         sudo sed -i 's/BACKEND_IP_PLACEHOLDER/${vsphere_virtual_machine.backend.default_ip_address}/g' /etc/netmapper/frontend.env
         sudo systemctl restart netmapper-frontend

    4. Verify NETMapper is reachable at (port 80 maps to container port 8080):
         http://${vsphere_virtual_machine.frontend.default_ip_address}
       Over plain HTTP, login works only with cookie_secure = false.
  EOT
}
