locals {
  # Ubuntu 24.04 LTS, Canonical's current marketplace offer. Azure resolves
  # "latest" itself at deploy time - no AMI-style lookup data source needed.
  ubuntu_image = {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  ssh_public_key = file(pathexpand(var.ssh_public_key_path))
}

# ---------------------------------------------------------------------------
# Gateway / NIDS : router + NAT between the attacker and the target, Suricata,
# Zeek, Splunk UF (and the optional WireGuard endpoint)
#   edge NIC      : public IP - SSH jump host, NAT to the internet
#   monitored NIC : toward the target
#   attacker NIC  : from the attacker VM
# (Standard_D4s_v3 supports >= 3 NICs; see the vm_sizes variable's note on
# checking this before resizing)
# ---------------------------------------------------------------------------

resource "azurerm_public_ip" "gateway" {
  name                = "${var.project_name}-gateway-pip"
  resource_group_name = azurerm_resource_group.lab.name
  location            = azurerm_resource_group.lab.location
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_network_interface" "gateway_edge" {
  name                           = "${var.project_name}-gateway-edge"
  resource_group_name            = azurerm_resource_group.lab.name
  location                       = azurerm_resource_group.lab.location
  ip_forwarding_enabled          = true
  accelerated_networking_enabled = false

  ip_configuration {
    name                          = "edge"
    subnet_id                     = azurerm_subnet.edge.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.ips.gateway_edge
    public_ip_address_id          = azurerm_public_ip.gateway.id
  }
}

resource "azurerm_network_interface" "gateway_mon" {
  name                  = "${var.project_name}-gateway-monitored"
  resource_group_name   = azurerm_resource_group.lab.name
  location              = azurerm_resource_group.lab.location
  ip_forwarding_enabled = true

  ip_configuration {
    name                          = "monitored"
    subnet_id                     = azurerm_subnet.monitored.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.ips.gateway_mon
  }
}

resource "azurerm_network_interface" "gateway_att" {
  name                  = "${var.project_name}-gateway-attacker"
  resource_group_name   = azurerm_resource_group.lab.name
  location              = azurerm_resource_group.lab.location
  ip_forwarding_enabled = true

  ip_configuration {
    name                          = "attacker"
    subnet_id                     = azurerm_subnet.attacker.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.ips.gateway_att
  }
}

resource "azurerm_network_interface_security_group_association" "gateway" {
  for_each = {
    edge = azurerm_network_interface.gateway_edge.id
    mon  = azurerm_network_interface.gateway_mon.id
    att  = azurerm_network_interface.gateway_att.id
  }

  network_interface_id      = each.value
  network_security_group_id = azurerm_network_security_group.role["gateway"].id
}

resource "azurerm_network_interface_application_security_group_association" "gateway" {
  for_each = {
    edge = azurerm_network_interface.gateway_edge.id
    mon  = azurerm_network_interface.gateway_mon.id
    att  = azurerm_network_interface.gateway_att.id
  }

  network_interface_id          = each.value
  application_security_group_id = azurerm_application_security_group.role["gateway"].id
}

resource "azurerm_linux_virtual_machine" "gateway" {
  name                            = "${var.project_name}-gateway"
  resource_group_name             = azurerm_resource_group.lab.name
  location                        = azurerm_resource_group.lab.location
  size                            = var.vm_sizes["gateway"]
  admin_username                  = "ubuntu"
  disable_password_authentication = true

  network_interface_ids = [
    azurerm_network_interface.gateway_edge.id,
    azurerm_network_interface.gateway_mon.id,
    azurerm_network_interface.gateway_att.id,
  ]

  admin_ssh_key {
    username   = "ubuntu"
    public_key = local.ssh_public_key
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
    disk_size_gb         = var.root_volume_gb["gateway"]
  }

  source_image_reference {
    publisher = local.ubuntu_image.publisher
    offer     = local.ubuntu_image.offer
    sku       = local.ubuntu_image.sku
    version   = local.ubuntu_image.version
  }

  tags = { Role = "gateway" }
}

# ---------------------------------------------------------------------------
# Private hosts (single NIC, no public IP), including the attacker VM
# ---------------------------------------------------------------------------
locals {
  private_hosts = {
    attacker = { subnet = azurerm_subnet.attacker.id, ip = local.ips.attacker, image_id = var.attacker_image_id, admin_user = var.attacker_ssh_user }
    target   = { subnet = azurerm_subnet.monitored.id, ip = local.ips.target, image_id = null, admin_user = "ubuntu" }
    wazuh    = { subnet = azurerm_subnet.mgmt.id, ip = local.ips.wazuh, image_id = null, admin_user = "ubuntu" }
    splunk   = { subnet = azurerm_subnet.mgmt.id, ip = local.ips.splunk, image_id = null, admin_user = "ubuntu" }
    grafana  = { subnet = azurerm_subnet.mgmt.id, ip = local.ips.grafana, image_id = null, admin_user = "ubuntu" }
  }
}

resource "azurerm_network_interface" "private" {
  for_each = local.private_hosts

  name                = "${var.project_name}-${each.key}"
  resource_group_name = azurerm_resource_group.lab.name
  location            = azurerm_resource_group.lab.location

  ip_configuration {
    name                          = each.key
    subnet_id                     = each.value.subnet
    private_ip_address_allocation = "Static"
    private_ip_address            = each.value.ip
  }
}

resource "azurerm_network_interface_security_group_association" "private" {
  for_each = local.private_hosts

  network_interface_id      = azurerm_network_interface.private[each.key].id
  network_security_group_id = azurerm_network_security_group.role[each.key].id
}

resource "azurerm_network_interface_application_security_group_association" "private" {
  for_each = local.private_hosts

  network_interface_id          = azurerm_network_interface.private[each.key].id
  application_security_group_id = azurerm_application_security_group.role[each.key].id
}

resource "azurerm_linux_virtual_machine" "private" {
  for_each = local.private_hosts

  name                            = "${var.project_name}-${each.key}"
  resource_group_name             = azurerm_resource_group.lab.name
  location                        = azurerm_resource_group.lab.location
  size                            = var.vm_sizes[each.key]
  admin_username                  = each.value.admin_user
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.private[each.key].id]

  admin_ssh_key {
    username   = each.value.admin_user
    public_key = local.ssh_public_key
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
    disk_size_gb         = var.root_volume_gb[each.key]
  }

  # Custom (e.g. Kali Marketplace) image if attacker_image_id is set,
  # otherwise the same stock Ubuntu 24.04 image as every other host.
  source_image_id = each.value.image_id

  dynamic "source_image_reference" {
    for_each = each.value.image_id == null ? [1] : []
    content {
      publisher = local.ubuntu_image.publisher
      offer     = local.ubuntu_image.offer
      sku       = local.ubuntu_image.sku
      version   = local.ubuntu_image.version
    }
  }

  tags = { Role = each.key }

  # Routes (via the gateway) must exist before first boot/provisioning.
  depends_on = [
    azurerm_route.monitored_default,
    azurerm_route.mgmt_default,
    azurerm_route.attacker_default,
    azurerm_route.attacker_to_monitored,
    azurerm_route.monitored_to_attacker,
    azurerm_route.monitored_to_tunnel,
  ]
}
