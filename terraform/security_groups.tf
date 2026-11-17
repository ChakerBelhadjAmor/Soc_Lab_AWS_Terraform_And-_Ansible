# ---------------------------------------------------------------------------
# "Who can talk to whom" matrix
#
# One security group per role, NO shared management subnet trust: every
# allowed flow is listed explicitly below, and each flow creates BOTH the
# ingress rule on the destination and the egress rule on the source.
# Anything not listed is denied.
# ---------------------------------------------------------------------------

locals {
  roles = ["gateway", "target", "wazuh", "splunk", "grafana"]

  attacker_cidr = coalesce(var.attacker_cidr, var.operator_cidr)

  # from/to are role names, or the special keys "operator", "tunnel"
  # (WireGuard range, used as a CIDR) and "internet".
  flows = {
    operator_ssh_gateway = { from = "operator", to = "gateway", proto = "tcp", from_port = 22, to_port = 22, desc = "Operator SSH / jump host" }
    wireguard_in         = { from = "attacker", to = "gateway", proto = "udp", from_port = var.wg_port, to_port = var.wg_port, desc = "WireGuard from attacker machine" }

    # Configuration management and analyst access, always via the gateway
    gw_ssh_target  = { from = "gateway", to = "target", proto = "tcp", from_port = 22, to_port = 22, desc = "Ansible via jump host" }
    gw_ssh_wazuh   = { from = "gateway", to = "wazuh", proto = "tcp", from_port = 22, to_port = 22, desc = "Ansible via jump host" }
    gw_ssh_splunk  = { from = "gateway", to = "splunk", proto = "tcp", from_port = 22, to_port = 22, desc = "Ansible via jump host" }
    gw_ssh_grafana = { from = "gateway", to = "grafana", proto = "tcp", from_port = 22, to_port = 22, desc = "Ansible via jump host" }
    gw_splunk_web  = { from = "gateway", to = "splunk", proto = "tcp", from_port = 8000, to_port = 8000, desc = "Analyst Splunk Web (SSH port-forward)" }
    gw_grafana_web = { from = "gateway", to = "grafana", proto = "tcp", from_port = 3000, to_port = 3000, desc = "Analyst Grafana (SSH port-forward)" }

    # Attack surface: only what the scenarios need, only from the tunnel
    tunnel_ssh_target  = { from = "tunnel", to = "target", proto = "tcp", from_port = 22, to_port = 22, desc = "Attack: SSH brute force" }
    tunnel_http_target = { from = "tunnel", to = "target", proto = "tcp", from_port = 80, to_port = 80, desc = "Attack: web (DVWA)" }
    tunnel_icmp_target = { from = "tunnel", to = "target", proto = "icmp", from_port = -1, to_port = -1, desc = "Attack: ping / recon" }

    # Telemetry pipeline
    wazuh_agent_enroll = { from = "target", to = "wazuh", proto = "tcp", from_port = 1514, to_port = 1515, desc = "Wazuh agent events + enrolment" }
    uf_wazuh_splunk    = { from = "wazuh", to = "splunk", proto = "tcp", from_port = 9997, to_port = 9997, desc = "Universal Forwarder (TLS + client cert)" }
    uf_gateway_splunk  = { from = "gateway", to = "splunk", proto = "tcp", from_port = 9997, to_port = 9997, desc = "Universal Forwarder (TLS + client cert)" }
    grafana_splunk_api = { from = "grafana", to = "splunk", proto = "tcp", from_port = 8089, to_port = 8089, desc = "Grafana -> Splunk REST API (TLS)" }
  }

  # Special (non-role) sources expressed as CIDRs
  cidr_sources = {
    operator = var.operator_cidr
    attacker = local.attacker_cidr
    tunnel   = var.wg_tunnel_cidr
  }

  # Package installs: private hosts -> internet through the gateway NAT.
  # Removed entirely when egress_enabled = false.
  internet_ports = [
    { proto = "tcp", port = 80 },
    { proto = "tcp", port = 443 },
    { proto = "tcp", port = 53 },
    { proto = "udp", port = 53 },
  ]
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

# WireGuard data is sent back to the attacker endpoint (UDP, port chosen by
# the client / its NAT), so the gateway needs an explicit egress rule.
resource "aws_vpc_security_group_egress_rule" "wireguard_out" {
  security_group_id = aws_security_group.role["gateway"].id
  description       = "WireGuard traffic to the attacker endpoint"
  ip_protocol       = "udp"
  from_port         = 1024
  to_port           = 65535
  cidr_ipv4         = local.attacker_cidr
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

# Gateway must forward traffic for the monitored subnet (attacker <-> target)
# and accept NAT traffic from private subnets.
resource "aws_vpc_security_group_egress_rule" "gateway_to_monitored" {
  security_group_id = aws_security_group.role["gateway"].id
  description       = "Forward attacker traffic to the monitored subnet"
  ip_protocol       = "-1"
  cidr_ipv4         = var.monitored_subnet_cidr
}

resource "aws_vpc_security_group_ingress_rule" "gateway_from_private_nat" {
  for_each = { for p in local.internet_ports : "${p.proto}-${p.port}" => p if var.egress_enabled }

  security_group_id = aws_security_group.role["gateway"].id
  description       = "NAT egress from private subnets"
  ip_protocol       = each.value.proto
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = var.mgmt_subnet_cidr
}

resource "aws_vpc_security_group_ingress_rule" "gateway_from_monitored_nat" {
  for_each = { for p in local.internet_ports : "${p.proto}-${p.port}" => p if var.egress_enabled }

  security_group_id = aws_security_group.role["gateway"].id
  description       = "NAT egress from private subnets"
  ip_protocol       = each.value.proto
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = var.monitored_subnet_cidr
}

# Egress to the internet: gateway (NAT + its own updates) and private hosts
# (they reach the gateway ENI, which then NATs). Gated by egress_enabled.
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
