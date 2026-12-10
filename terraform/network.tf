locals {
  # Fixed addressing plan (Azure reserves the first 4 addresses of every subnet).
  ips = {
    gateway_edge = cidrhost(var.edge_subnet_cidr, 11)
    gateway_mon  = cidrhost(var.monitored_subnet_cidr, 11)
    gateway_att  = cidrhost(var.attacker_subnet_cidr, 11)
    attacker     = cidrhost(var.attacker_subnet_cidr, 20)
    target       = cidrhost(var.monitored_subnet_cidr, 20)
    wazuh        = cidrhost(var.mgmt_subnet_cidr, 10)
    splunk       = cidrhost(var.mgmt_subnet_cidr, 30)
    grafana      = cidrhost(var.mgmt_subnet_cidr, 40)
  }
}

resource "azurerm_resource_group" "lab" {
  name     = "${var.project_name}-rg"
  location = var.location
}

resource "azurerm_virtual_network" "lab" {
  name                = "${var.project_name}-vnet"
  resource_group_name = azurerm_resource_group.lab.name
  location            = azurerm_resource_group.lab.location
  address_space       = [var.vnet_cidr]
}

# ---------------------------------------------------------------------------
# Subnets
#   edge      : public, holds only the gateway/NIDS (SSH jump host, NAT)
#   attacker  : private, the attacker VM (its only path to the target is the gateway)
#   monitored : private, target server (all attack traffic crosses the NIDS)
#   mgmt      : private, SOC components (Wazuh, Splunk, Grafana)
# ---------------------------------------------------------------------------
resource "azurerm_subnet" "edge" {
  name                 = "${var.project_name}-edge"
  resource_group_name  = azurerm_resource_group.lab.name
  virtual_network_name = azurerm_virtual_network.lab.name
  address_prefixes     = [var.edge_subnet_cidr]
}

resource "azurerm_subnet" "attacker" {
  name                 = "${var.project_name}-attacker"
  resource_group_name  = azurerm_resource_group.lab.name
  virtual_network_name = azurerm_virtual_network.lab.name
  address_prefixes     = [var.attacker_subnet_cidr]
}

resource "azurerm_subnet" "monitored" {
  name                 = "${var.project_name}-monitored"
  resource_group_name  = azurerm_resource_group.lab.name
  virtual_network_name = azurerm_virtual_network.lab.name
  address_prefixes     = [var.monitored_subnet_cidr]
}

resource "azurerm_subnet" "mgmt" {
  name                 = "${var.project_name}-mgmt"
  resource_group_name  = azurerm_resource_group.lab.name
  virtual_network_name = azurerm_virtual_network.lab.name
  address_prefixes     = [var.mgmt_subnet_cidr]
}

# ---------------------------------------------------------------------------
# Route tables (UDRs)
#
# Azure gives every subnet direct internet access and VNet-wide reachability
# by default (unlike AWS, there is no "no route = no access" starting point),
# so every non-edge subnet gets an EXPLICIT route table here: it is what
# forces attacker <-> target traffic through the gateway's sensors, and what
# the egress_enabled lockdown switch actually toggles (a real route to the
# gateway, or an explicit None/blackhole route - never Azure's implicit
# default).
# ---------------------------------------------------------------------------

resource "azurerm_route_table" "attacker" {
  name                = "${var.project_name}-attacker"
  resource_group_name = azurerm_resource_group.lab.name
  location            = azurerm_resource_group.lab.location
}

resource "azurerm_route" "attacker_to_monitored" {
  name                   = "to-monitored-via-gateway"
  resource_group_name    = azurerm_resource_group.lab.name
  route_table_name       = azurerm_route_table.attacker.name
  address_prefix         = var.monitored_subnet_cidr
  next_hop_type          = "VirtualAppliance"
  next_hop_in_ip_address = local.ips.gateway_att
}

resource "azurerm_route" "attacker_default" {
  name                   = "default"
  resource_group_name    = azurerm_resource_group.lab.name
  route_table_name       = azurerm_route_table.attacker.name
  address_prefix         = "0.0.0.0/0"
  next_hop_type          = var.egress_enabled ? "VirtualAppliance" : "None"
  next_hop_in_ip_address = var.egress_enabled ? local.ips.gateway_att : null
}

resource "azurerm_subnet_route_table_association" "attacker" {
  subnet_id      = azurerm_subnet.attacker.id
  route_table_id = azurerm_route_table.attacker.id
}

resource "azurerm_route_table" "monitored" {
  name                = "${var.project_name}-monitored"
  resource_group_name = azurerm_resource_group.lab.name
  location            = azurerm_resource_group.lab.location
}

# Replies to the attacker must go back through the gateway, otherwise the NIDS
# would only see half of each conversation.
resource "azurerm_route" "monitored_to_attacker" {
  name                   = "to-attacker-via-gateway"
  resource_group_name    = azurerm_resource_group.lab.name
  route_table_name       = azurerm_route_table.monitored.name
  address_prefix         = var.attacker_subnet_cidr
  next_hop_type          = "VirtualAppliance"
  next_hop_in_ip_address = local.ips.gateway_mon
}

# Optional physical attacker (WireGuard): same requirement for its tunnel range.
resource "azurerm_route" "monitored_to_tunnel" {
  count                  = var.enable_wireguard ? 1 : 0
  name                   = "to-wg-tunnel-via-gateway"
  resource_group_name    = azurerm_resource_group.lab.name
  route_table_name       = azurerm_route_table.monitored.name
  address_prefix         = var.wg_tunnel_cidr
  next_hop_type          = "VirtualAppliance"
  next_hop_in_ip_address = local.ips.gateway_mon
}

resource "azurerm_route" "monitored_default" {
  name                   = "default"
  resource_group_name    = azurerm_resource_group.lab.name
  route_table_name       = azurerm_route_table.monitored.name
  address_prefix         = "0.0.0.0/0"
  next_hop_type          = var.egress_enabled ? "VirtualAppliance" : "None"
  next_hop_in_ip_address = var.egress_enabled ? local.ips.gateway_mon : null
}

resource "azurerm_subnet_route_table_association" "monitored" {
  subnet_id      = azurerm_subnet.monitored.id
  route_table_id = azurerm_route_table.monitored.id
}

resource "azurerm_route_table" "mgmt" {
  name                = "${var.project_name}-mgmt"
  resource_group_name = azurerm_resource_group.lab.name
  location            = azurerm_resource_group.lab.location
}

# The gateway has no NIC in the management subnet: its internet traffic goes
# out via the gateway's edge-subnet address (the gateway's own NSG + nftables
# NAT it from there), and it reaches Splunk/Wazuh/Grafana over the VNet's
# normal (unrouted) reachability - the NSGs are what decide who may talk to
# whom, same as the other subnets.
resource "azurerm_route" "mgmt_default" {
  name                   = "default"
  resource_group_name    = azurerm_resource_group.lab.name
  route_table_name       = azurerm_route_table.mgmt.name
  address_prefix         = "0.0.0.0/0"
  next_hop_type          = var.egress_enabled ? "VirtualAppliance" : "None"
  next_hop_in_ip_address = var.egress_enabled ? local.ips.gateway_edge : null
}

resource "azurerm_subnet_route_table_association" "mgmt" {
  subnet_id      = azurerm_subnet.mgmt.id
  route_table_id = azurerm_route_table.mgmt.id
}

# The edge subnet keeps Azure's implicit internet route (no UDR needed: a
# public IP is attached directly to the gateway's edge NIC).
