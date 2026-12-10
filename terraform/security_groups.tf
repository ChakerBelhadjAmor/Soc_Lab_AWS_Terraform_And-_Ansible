# ---------------------------------------------------------------------------
# "Who can talk to whom" matrix
#
# One NSG per role, attached to that role's NIC(s). Application Security
# Groups (ASGs) are the Azure equivalent of an AWS security-group reference:
# a rule can say "from the gateway's ASG" instead of a fixed CIDR, exactly
# like the AWS version said "from this security group".
#
# IMPORTANT Azure-specific correction: unlike AWS security groups (which deny
# everything by default, in both directions), Azure NSGs ship with built-in
# default rules that ALLOW all traffic within the VNet and ALL outbound
# traffic to the internet (both at priority 65000). Left alone, that would
# silently defeat this whole "no shared management subnet trust" design. Every
# role's NSG therefore ends with an explicit, low-priority deny-all-VNet rule
# (both directions) that sits below our own allow rules but above Azure's
# permissive defaults - this is what actually recreates AWS's default-deny
# posture.
#
# Attack traffic is special: the gateway forwards it WITHOUT NAT, so the
# target sees the attacker's real source address. An ASG reference would
# match the gateway, not the attacker, so those rules use CIDRs (see
# attack_ports below) - same reasoning as the AWS version.
# ---------------------------------------------------------------------------

locals {
  roles = ["gateway", "attacker", "target", "wazuh", "splunk", "grafana"]

  wg_peer_cidr = coalesce(var.attacker_cidr, var.operator_cidr)

  # from/to are role names, or the special key "operator" (a CIDR).
  flows = {
    operator_ssh_gateway = { from = "operator", to = "gateway", proto = "Tcp", port = "22", desc = "Operator SSH / jump host" }

    # Configuration management and analyst access, always via the gateway
    gw_ssh_attacker = { from = "gateway", to = "attacker", proto = "Tcp", port = "22", desc = "Operator / Ansible via jump host" }
    gw_ssh_target   = { from = "gateway", to = "target", proto = "Tcp", port = "22", desc = "Ansible via jump host" }
    gw_ssh_wazuh    = { from = "gateway", to = "wazuh", proto = "Tcp", port = "22", desc = "Ansible via jump host" }
    gw_ssh_splunk   = { from = "gateway", to = "splunk", proto = "Tcp", port = "22", desc = "Ansible via jump host" }
    gw_ssh_grafana  = { from = "gateway", to = "grafana", proto = "Tcp", port = "22", desc = "Ansible via jump host" }
    gw_splunk_web   = { from = "gateway", to = "splunk", proto = "Tcp", port = "8000", desc = "Analyst Splunk Web (SSH port-forward)" }
    gw_grafana_web  = { from = "gateway", to = "grafana", proto = "Tcp", port = "3000", desc = "Analyst Grafana (SSH port-forward)" }

    # Telemetry pipeline
    wazuh_agent_enroll = { from = "target", to = "wazuh", proto = "Tcp", port = "1514-1515", desc = "Wazuh agent events + enrolment" }
    uf_wazuh_splunk    = { from = "wazuh", to = "splunk", proto = "Tcp", port = "9997", desc = "Universal Forwarder (TLS + client cert)" }
    uf_gateway_splunk  = { from = "gateway", to = "splunk", proto = "Tcp", port = "9997", desc = "Universal Forwarder (TLS + client cert)" }
    grafana_splunk_api = { from = "grafana", to = "splunk", proto = "Tcp", port = "8089", desc = "Grafana to Splunk REST API (TLS)" }
  }

  # Special (non-role) sources expressed as CIDRs
  cidr_sources = {
    operator = var.operator_cidr
  }

  # The only ports the TARGET answers on (scenarios S1-S5). The attacker's own
  # egress stays unrestricted by port (see attacker_to_monitored below) so
  # recon tools can probe arbitrary ports; this is what makes nmap report
  # "filtered" instead of "closed" for everything else.
  attack_ports = {
    ssh  = { proto = "Tcp", port = "22", desc = "Attack: SSH brute force" }
    http = { proto = "Tcp", port = "80", desc = "Attack: web (DVWA)" }
    icmp = { proto = "Icmp", port = "*", desc = "Attack: ping / recon" }
  }

  # Package installs: private hosts -> internet through the gateway NAT.
  # Removed entirely when egress_enabled = false.
  internet_ports = [
    { proto = "Tcp", port = "80" },
    { proto = "Tcp", port = "443" },
    { proto = "Tcp", port = "53" },
    { proto = "Udp", port = "53" },
  ]

  # Subnets whose hosts are NATed by the gateway
  nat_clients = {
    mgmt      = var.mgmt_subnet_cidr
    monitored = var.monitored_subnet_cidr
    attacker  = var.attacker_subnet_cidr
  }

  nat_rules = {
    for pair in setproduct(keys(local.nat_clients), local.internet_ports) :
    "${pair[0]}-${pair[1].proto}-${pair[1].port}" => { net = pair[0], p = pair[1] }
    # The attacker subnet is already covered by gateway_from_attacker's
    # all-protocols rule.
    if var.egress_enabled && pair[0] != "attacker"
  }
  nat_rule_priority = { for idx, k in sort(keys(local.nat_rules)) : k => idx }

  # Internet egress, scoped to the same ports as the NAT rules above (package
  # installs only) - never a blanket allow-all-to-Internet.
  internet_egress_rules = {
    for pair in setproduct(local.roles, local.internet_ports) :
    "${pair[0]}-${pair[1].proto}-${pair[1].port}" => { role = pair[0], p = pair[1] }
    if var.egress_enabled
  }
  internet_egress_priority = { for idx, k in sort(keys(local.internet_egress_rules)) : k => idx }
}

resource "azurerm_network_security_group" "role" {
  for_each = toset(local.roles)

  name                = "${var.project_name}-${each.key}"
  resource_group_name = azurerm_resource_group.lab.name
  location            = azurerm_resource_group.lab.location
}

resource "azurerm_application_security_group" "role" {
  for_each = toset(local.roles)

  name                = "${var.project_name}-${each.key}-asg"
  resource_group_name = azurerm_resource_group.lab.name
  location            = azurerm_resource_group.lab.location
}

# --- Flows between lab roles -------------------------------------------------

# Ingress on the destination's NSG
resource "azurerm_network_security_rule" "flow_in" {
  for_each = { for idx, k in sort(keys(local.flows)) : k => idx }

  name                        = "flow-in-${each.key}"
  priority                    = 200 + each.value
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = local.flows[each.key].proto
  source_port_range           = "*"
  destination_port_range      = local.flows[each.key].port
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role[local.flows[each.key].to].name

  source_address_prefix                 = try(local.cidr_sources[local.flows[each.key].from], null)
  source_application_security_group_ids = contains(keys(local.cidr_sources), local.flows[each.key].from) ? null : [azurerm_application_security_group.role[local.flows[each.key].from].id]
}

# Egress on the source's NSG (only for flows that originate from a lab role)
resource "azurerm_network_security_rule" "flow_out" {
  for_each = { for idx, k in sort(keys({ for k, f in local.flows : k => f if !contains(keys(local.cidr_sources), f.from) })) :
    k => idx
  }

  name                        = "flow-out-${each.key}"
  priority                    = 1200 + each.value
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = local.flows[each.key].proto
  source_port_range           = "*"
  destination_port_range      = local.flows[each.key].port
  source_address_prefix       = "*"
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role[local.flows[each.key].from].name

  destination_application_security_group_ids = [azurerm_application_security_group.role[local.flows[each.key].to].id]
}

# --- Attack path: attacker VM -> gateway -> target ---------------------------

# The attacker VM may send ANY protocol/port toward the monitored subnet.
# Containment comes from the CIDR scope (monitored subnet only, never the
# management subnet) and from the target's own ingress rule below.
resource "azurerm_network_security_rule" "attacker_to_monitored" {
  name                        = "attack-egress-to-monitored"
  priority                    = 2000
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefix       = "*"
  destination_address_prefix  = var.monitored_subnet_cidr
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role["attacker"].name
}

# The gateway's attacker-side NIC receives and forwards that traffic
# unfiltered by port; only the target's own NSG (below) decides what gets a
# response.
resource "azurerm_network_security_rule" "gateway_from_attacker" {
  name                        = "attack-ingress-from-attacker"
  priority                    = 2001
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefix       = var.attacker_subnet_cidr
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role["gateway"].name
}

resource "azurerm_network_security_rule" "gateway_to_monitored" {
  name                        = "forward-to-monitored"
  priority                    = 2002
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefix       = "*"
  destination_address_prefix  = var.monitored_subnet_cidr
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role["gateway"].name
}

# The target answers only on its real services, and only from the attacker
# subnet, with the attacker's real source address (no NAT, so detections and
# correlation keep the real IP). Everything else reaches the wire (so
# Suricata/Zeek see it) but gets no response (nmap: "filtered").
resource "azurerm_network_security_rule" "target_from_attacker" {
  for_each = { for idx, k in sort(keys(local.attack_ports)) : k => idx }

  name                        = "target-from-attacker-${each.key}"
  priority                    = 2100 + each.value
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = local.attack_ports[each.key].proto
  source_port_range           = "*"
  destination_port_range      = local.attack_ports[each.key].port
  source_address_prefix       = var.attacker_subnet_cidr
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role["target"].name
}

# --- Optional physical attacker through WireGuard ----------------------------

resource "azurerm_network_security_rule" "wireguard_in" {
  count = var.enable_wireguard ? 1 : 0

  name                        = "wireguard-in"
  priority                    = 2200
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Udp"
  source_port_range           = "*"
  destination_port_range      = tostring(var.wg_port)
  source_address_prefix       = local.wg_peer_cidr
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role["gateway"].name
}

resource "azurerm_network_security_rule" "wireguard_out" {
  count = var.enable_wireguard ? 1 : 0

  name                        = "wireguard-out"
  priority                    = 2201
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = "Udp"
  source_port_range           = "*"
  destination_port_range      = "1024-65535"
  source_address_prefix       = "*"
  destination_address_prefix  = local.wg_peer_cidr
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role["gateway"].name
}

resource "azurerm_network_security_rule" "target_from_tunnel" {
  for_each = var.enable_wireguard ? { for idx, k in sort(keys(local.attack_ports)) : k => idx } : {}

  name                        = "target-from-tunnel-${each.key}"
  priority                    = 2300 + each.value
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = local.attack_ports[each.key].proto
  source_port_range           = "*"
  destination_port_range      = local.attack_ports[each.key].port
  source_address_prefix       = var.wg_tunnel_cidr
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role["target"].name
}

# --- NAT to the internet (package installs), removed by lockdown ------------

resource "azurerm_network_security_rule" "gateway_nat_in" {
  for_each = local.nat_rules

  name                        = "nat-in-${each.key}"
  priority                    = 3000 + local.nat_rule_priority[each.key]
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = each.value.p.proto
  source_port_range           = "*"
  destination_port_range      = each.value.p.port
  source_address_prefix       = local.nat_clients[each.value.net]
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role["gateway"].name
}

# Internet egress, scoped to the exact package-install ports (not Azure's
# implicit, unscoped AllowInternetOutBound default): an explicit allow per
# role/port when egress is enabled, and - always, regardless of
# egress_enabled - an explicit deny-all-else-to-Internet below it, so nothing
# wider ever reaches the internet from any role.
resource "azurerm_network_security_rule" "internet_egress_allow" {
  for_each = local.internet_egress_rules

  name                        = "internet-egress-${each.key}"
  priority                    = 3100 + local.internet_egress_priority[each.key]
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = each.value.p.proto
  source_port_range           = "*"
  destination_port_range      = each.value.p.port
  source_address_prefix       = "*"
  destination_address_prefix  = "Internet"
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role[each.value.role].name
}

resource "azurerm_network_security_rule" "internet_egress_deny" {
  for_each = toset(local.roles)

  name                        = "internet-egress-deny"
  priority                    = 3190
  direction                   = "Outbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefix       = "*"
  destination_address_prefix  = "Internet"
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role[each.key].name
}

# --- Restore AWS-equivalent default-deny (see file header) ------------------

resource "azurerm_network_security_rule" "deny_vnet_in" {
  for_each = toset(local.roles)

  name                        = "deny-vnet-in"
  priority                    = 4000
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefix       = "VirtualNetwork"
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role[each.key].name
}

resource "azurerm_network_security_rule" "deny_vnet_out" {
  for_each = toset(local.roles)

  name                        = "deny-vnet-out"
  priority                    = 4001
  direction                   = "Outbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefix       = "*"
  destination_address_prefix  = "VirtualNetwork"
  resource_group_name         = azurerm_resource_group.lab.name
  network_security_group_name = azurerm_network_security_group.role[each.key].name
}
