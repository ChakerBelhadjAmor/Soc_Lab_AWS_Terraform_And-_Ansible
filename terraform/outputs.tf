output "gateway_public_ip" {
  description = "WireGuard endpoint and SSH jump host."
  value       = aws_eip.gateway.public_ip
}

output "private_ips" {
  value = merge(local.ips, {})
}

output "next_steps" {
  value = <<-EOT
    1. ansible-playbook -i ansible/inventory/hosts.yml ansible/site.yml   (see README)
    2. Edit ansible/artifacts/kali-wg0.conf (paste the attacker private key), then on the attacker machine: sudo wg-quick up ./kali-wg0.conf
    3. SSH jump host: ssh ubuntu@${aws_eip.gateway.public_ip}
  EOT
}

# Generated Ansible inventory (gitignored: it contains the public IP).
resource "local_file" "ansible_inventory" {
  filename             = "${path.module}/../ansible/inventory/hosts.yml"
  file_permission      = "0600"
  directory_permission = "0755"

  content = yamlencode({
    all = {
      vars = {
        ansible_user               = "ubuntu"
        ansible_python_interpreter = "/usr/bin/python3"
        ansible_ssh_common_args    = "-o StrictHostKeyChecking=accept-new -o ProxyJump=ubuntu@${aws_eip.gateway.public_ip}"
        gateway_public_ip          = aws_eip.gateway.public_ip
        wg_port                    = var.wg_port
        wg_tunnel_cidr             = var.wg_tunnel_cidr
        kali_wg_public_key         = var.kali_wg_public_key
        monitored_subnet_cidr      = var.monitored_subnet_cidr
        mgmt_subnet_cidr           = var.mgmt_subnet_cidr
        vpc_cidr                   = var.vpc_cidr
        gateway_mon_mac            = aws_network_interface.gateway_mon.mac_address
        gateway_mgmt_mac           = aws_network_interface.gateway_mgmt.mac_address
        gateway_monitored_ip       = local.ips.gateway_mon
        gateway_mgmt_ip            = local.ips.gateway_mgmt
        gateway_edge_ip            = local.ips.gateway_edge
        target_ip                  = local.ips.target
        wazuh_ip                   = local.ips.wazuh
        splunk_ip                  = local.ips.splunk
        grafana_ip                 = local.ips.grafana
      }
      children = {
        gateway = {
          hosts = {
            soc-gateway = {
              # The jump host itself is reached directly, not through itself.
              ansible_host            = aws_eip.gateway.public_ip
              ansible_ssh_common_args = "-o StrictHostKeyChecking=accept-new"
            }
          }
        }
        target  = { hosts = { soc-target = { ansible_host = local.ips.target } } }
        wazuh   = { hosts = { soc-wazuh = { ansible_host = local.ips.wazuh } } }
        splunk  = { hosts = { soc-splunk = { ansible_host = local.ips.splunk } } }
        grafana = { hosts = { soc-grafana = { ansible_host = local.ips.grafana } } }
      }
    }
  })
}
