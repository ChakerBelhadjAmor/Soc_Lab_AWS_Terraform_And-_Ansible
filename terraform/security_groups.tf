# ---------------------------------------------------------------------------
# "Who can talk to whom" matrix
#
# One security group per role, NO shared management subnet trust: every
# allowed flow is listed explicitly below. Flows between lab roles create BOTH
# the ingress rule on the destination and the egress rule on the source.
# Anything not listed is denied.
#
# Attack traffic is special: the gateway forwards it WITHOUT NAT, so the target
# sees the attacker's real source address. A security-group reference would
# match the gateway, not the attacker, so those rules use CIDRs (see
# attack_ports below).
# ---------------------------------------------------------------------------

locals {
  roles = ["gateway", "attacker", "target", "wazuh", "splunk", "grafana"]

  wg_peer_cidr = coalesce(var.attacker_cidr, var.operator_cidr)

  # from/to are role names, or the special key "operator" (a CIDR).
  flows = {
    operator_ssh_gateway = { from = "operator", to = "gateway", proto = "tcp", from_port = 22, to_port = 22, desc = "Operator SSH / jump host" }

    # Configuration management and analyst access, always via the gateway
    gw_ssh_attacker = { from = "gateway", to = "attacker", proto = "tcp", from_port = 22, to_port = 22, desc = "Operator / Ansible via jump host" }
    gw_ssh_target   = { from = "gateway", to = "target", proto = "tcp", from_port = 22, to_port = 22, desc = "Ansible via jump host" }
    gw_ssh_wazuh    = { from = "gateway", to = "wazuh", proto = "tcp", from_port = 22, to_port = 22, desc = "Ansible via jump host" }
    gw_ssh_splunk   = { from = "gateway", to = "splunk", proto = "tcp", from_port = 22, to_port = 22, desc = "Ansible via jump host" }
    gw_ssh_grafana  = { from = "gateway", to = "grafana", proto = "tcp", from_port = 22, to_port = 22, desc = "Ansible via jump host" }
    gw_splunk_web   = { from = "gateway", to = "splunk", proto = "tcp", from_port = 8000, to_port = 8000, desc = "Analyst Splunk Web (SSH port-forward)" }
    gw_grafana_web  = { from = "gateway", to = "grafana", proto = "tcp", from_port = 3000, to_port = 3000, desc = "Analyst Grafana (SSH port-forward)" }

    # Telemetry pipeline
    wazuh_agent_enroll = { from = "target", to = "wazuh", proto = "tcp", from_port = 1514, to_port = 1515, desc = "Wazuh agent events + enrolment" }
    uf_wazuh_splunk    = { from = "wazuh", to = "splunk", proto = "tcp", from_port = 9997, to_port = 9997, desc = "Universal Forwarder (TLS + client cert)" }
    uf_gateway_splunk  = { from = "gateway", to = "splunk", proto = "tcp", from_port = 9997, to_port = 9997, desc = "Universal Forwarder (TLS + client cert)" }
    grafana_splunk_api = { from = "grafana", to = "splunk", proto = "tcp", from_port = 8089, to_port = 8089, desc = "Grafana to Splunk REST API (TLS)" }
  }

  # Special (non-role) sources expressed as CIDRs
  cidr_sources = {
    operator = var.operator_cidr
  }

  # The only ports the attacker may use against the target (scenarios S1-S5).
  attack_ports = {
    ssh  = { proto = "tcp", from_port = 22, to_port = 22, desc = "Attack: SSH brute force" }
    http = { proto = "tcp", from_port = 80, to_port = 80, desc = "Attack: web (DVWA)" }
    icmp = { proto = "icmp", from_port = -1, to_port = -1, desc = "Attack: ping / recon" }
  }

  # Package installs: private hosts -> internet through the gateway NAT.
  # Removed entirely when egress_enabled = false.
  internet_ports = [
    { proto = "tcp", port = 80 },
    { proto = "tcp", port = 443 },
    { proto = "tcp", port = 53 },
    { proto = "udp", port = 53 },
  ]

  # Subnets whose hosts are NATed by the gateway
  nat_clients = {
    mgmt      = var.mgmt_subnet_cidr
    monitored = var.monitored_subnet_cidr
    attacker  = var.attacker_subnet_cidr
  }
}

resource "aws_security_group" "role" {
  for_each = toset(local.roles)

  name        = "${var.project_name}-${each.key}"
  description = "${var.project_name} ${each.key}: explicit flows only"
  vpc_id      = aws_vpc.lab.id

  tags = { Name = "${var.project_name}-${each.key}" }

  lifecycle {
    create_before_destroy = true
  }
}

# --- Flows between lab roles -------------------------------------------------

# Ingress on the destination
resource "aws_vpc_security_group_ingress_rule" "flow" {
  for_each = local.flows

  security_group_id = aws_security_group.role[each.value.to].id
  description       = each.value.desc
  ip_protocol       = each.value.proto
  from_port         = each.value.from_port
  to_port           = each.value.to_port

  cidr_ipv4                    = try(local.cidr_sources[each.value.from], null)
  referenced_security_group_id = try(aws_security_group.role[each.value.from].id, null)
}

# Egress on the source (only for flows that originate from a lab role)
resource "aws_vpc_security_group_egress_rule" "flow" {
  for_each = { for k, f in local.flows : k => f if !contains(keys(local.cidr_sources), f.from) }

  security_group_id            = aws_security_group.role[each.value.from].id
  description                  = each.value.desc
  ip_protocol                  = each.value.proto
  from_port                    = each.value.from_port
  to_port                      = each.value.to_port
  referenced_security_group_id = aws_security_group.role[each.value.to].id
}

# --- Attack path: attacker VM -> gateway -> target ---------------------------

# The attacker VM may send ANY protocol/port toward the monitored subnet
# (recon tools like nmap must be able to probe arbitrary ports: a scenario
# that only ever touched the 2 open ports would not exercise scan detection
# at all). Containment comes from the CIDR scope (monitored subnet only,
# never the management subnet) and from the target's own ingress rule below,
# which still answers only on the services it actually runs.
resource "aws_vpc_security_group_egress_rule" "attacker_to_monitored" {
  security_group_id = aws_security_group.role["attacker"].id
  description       = "Attack traffic to the monitored subnet (any protocol/port, for realistic recon)"
  ip_protocol       = "-1"
  cidr_ipv4         = var.monitored_subnet_cidr
}

# The gateway's attacker-side interface receives and forwards that traffic
# unfiltered by port; only the target's own security group (below) decides
# what gets a response.
resource "aws_vpc_security_group_ingress_rule" "gateway_from_attacker" {
  security_group_id = aws_security_group.role["gateway"].id
  description       = "Forwarded attack traffic from the attacker subnet (any protocol/port)"
  ip_protocol       = "-1"
  cidr_ipv4         = var.attacker_subnet_cidr
}

# The target answers only on its real services, and only from the attacker
# subnet, with the attacker's real source address (no NAT, so detections and
# correlation keep the real IP). Everything else reaches the wire (so
# Suricata/Zeek see it) but gets no response from the target (nmap: "filtered").
resource "aws_vpc_security_group_ingress_rule" "target_from_attacker" {
  for_each = local.attack_ports

  security_group_id = aws_security_group.role["target"].id
  description       = each.value.desc
  ip_protocol       = each.value.proto
  from_port         = each.value.from_port
  to_port           = each.value.to_port
  cidr_ipv4         = var.attacker_subnet_cidr
}

# The gateway forwards toward the monitored subnet.
resource "aws_vpc_security_group_egress_rule" "gateway_to_monitored" {
  security_group_id = aws_security_group.role["gateway"].id
  description       = "Forward attack traffic to the monitored subnet"
  ip_protocol       = "-1"
  cidr_ipv4         = var.monitored_subnet_cidr
}

# --- Optional physical attacker through WireGuard ------------------------------

resource "aws_vpc_security_group_ingress_rule" "wireguard_in" {
  count = var.enable_wireguard ? 1 : 0

  security_group_id = aws_security_group.role["gateway"].id
  description       = "WireGuard from the physical attacker machine"
  ip_protocol       = "udp"
  from_port         = var.wg_port
  to_port           = var.wg_port
  cidr_ipv4         = local.wg_peer_cidr
}

# WireGuard data is sent back to the peer endpoint (UDP, port chosen by the
# client / its NAT), so the gateway needs an explicit egress rule.
resource "aws_vpc_security_group_egress_rule" "wireguard_out" {
  count = var.enable_wireguard ? 1 : 0

  security_group_id = aws_security_group.role["gateway"].id
  description       = "WireGuard traffic to the physical attacker endpoint"
  ip_protocol       = "udp"
  from_port         = 1024
  to_port           = 65535
  cidr_ipv4         = local.wg_peer_cidr
}

resource "aws_vpc_security_group_ingress_rule" "target_from_tunnel" {
  for_each = var.enable_wireguard ? local.attack_ports : {}

  security_group_id = aws_security_group.role["target"].id
  description       = "${each.value.desc} (WireGuard peer)"
  ip_protocol       = each.value.proto
  from_port         = each.value.from_port
  to_port           = each.value.to_port
  cidr_ipv4         = var.wg_tunnel_cidr
}

# --- NAT to the internet (package installs), removed by lockdown ---------------

resource "aws_vpc_security_group_ingress_rule" "gateway_nat" {
  for_each = {
    for pair in setproduct(keys(local.nat_clients), local.internet_ports) :
    "${pair[0]}-${pair[1].proto}-${pair[1].port}" => { net = pair[0], p = pair[1] }
    # The attacker subnet is already covered by gateway_from_attacker's
    # all-protocols rule; AWS rejects an overlapping specific-port rule as
    # a duplicate.
    if var.egress_enabled && pair[0] != "attacker"
  }

  security_group_id = aws_security_group.role["gateway"].id
  description       = "NAT egress from the ${each.value.net} subnet"
  ip_protocol       = each.value.p.proto
  from_port         = each.value.p.port
  to_port           = each.value.p.port
  cidr_ipv4         = local.nat_clients[each.value.net]
}

# Egress to the internet: gateway (NAT + its own updates) and private hosts
# (they reach the gateway, which then NATs). Gated by egress_enabled.
resource "aws_vpc_security_group_egress_rule" "internet" {
  for_each = {
    for pair in setproduct(local.roles, local.internet_ports) :
    "${pair[0]}-${pair[1].proto}-${pair[1].port}" => { role = pair[0], p = pair[1] }
    if var.egress_enabled
  }

  security_group_id = aws_security_group.role[each.value.role].id
  description       = "Package install / updates (disabled by lockdown)"
  ip_protocol       = each.value.p.proto
  from_port         = each.value.p.port
  to_port           = each.value.p.port
  cidr_ipv4         = "0.0.0.0/0"
}
