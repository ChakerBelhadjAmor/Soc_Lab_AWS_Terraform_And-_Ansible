output "gateway_public_ip" {
  description = "SSH jump host (and WireGuard endpoint when enable_wireguard = true)."
  value       = azurerm_public_ip.gateway.ip_address
}

output "private_ips" {
  value = merge(local.ips, {})
}

output "attacker_ssh_command" {
  description = "Open a shell on the attacker VM through the gateway (jump host)."
  value       = "ssh -J ubuntu@${azurerm_public_ip.gateway.ip_address} ${var.attacker_ssh_user}@${local.ips.attacker}"
}

output "next_steps" {
  value = <<-EOT
    1. make secrets && make deps && make provision   (see README)
    2. make lockdown                                 (isolate the lab before attacking)
    3. make attacker                                 (shell on the attacker VM)
       target to attack: ${local.ips.target}
  EOT
}

# Generated Ansible inventory (gitignored: it contains the public IP).
resource "local_file" "ansible_inventory" {
  filename             = "${path.module}/../ansible/inventory/hosts.yml"
  file_permission      = "0600"
  directory_permission = "0755"

  lifecycle {
    precondition {
      condition     = !var.enable_wireguard || length(var.kali_wg_public_key) == 44
      error_message = "enable_wireguard = true requires kali_wg_public_key (44-character WireGuard public key)."
    }
  }

  content = yamlencode({
    all = {
      vars = {
        ansible_user               = "ubuntu"
        ansible_python_interpreter = "/usr/bin/python3"
        ansible_ssh_common_args    = "-o StrictHostKeyChecking=accept-new -o ProxyJump=ubuntu@${azurerm_public_ip.gateway.ip_address}"
        gateway_public_ip          = azurerm_public_ip.gateway.ip_address
        enable_wireguard           = var.enable_wireguard
        wg_port                    = var.wg_port
        wg_tunnel_cidr             = var.wg_tunnel_cidr
        kali_wg_public_key         = var.kali_wg_public_key
        monitored_subnet_cidr      = var.monitored_subnet_cidr
        mgmt_subnet_cidr           = var.mgmt_subnet_cidr
        attacker_subnet_cidr       = var.attacker_subnet_cidr
        vpc_cidr                   = var.vnet_cidr
        gateway_mon_mac            = azurerm_network_interface.gateway_mon.mac_address
        gateway_att_mac            = azurerm_network_interface.gateway_att.mac_address
        gateway_monitored_ip       = local.ips.gateway_mon
        gateway_att_ip             = local.ips.gateway_att
        gateway_edge_ip            = local.ips.gateway_edge
        attacker_ip                = local.ips.attacker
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
              ansible_host            = azurerm_public_ip.gateway.ip_address
              ansible_ssh_common_args = "-o StrictHostKeyChecking=accept-new"
            }
          }
        }
        attacker = {
          hosts = {
            soc-attacker = {
              ansible_host = local.ips.attacker
              ansible_user = var.attacker_ssh_user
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
