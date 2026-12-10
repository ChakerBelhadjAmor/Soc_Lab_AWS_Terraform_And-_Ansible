data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  az = data.aws_availability_zones.available.names[0]

  # Fixed addressing plan (AWS reserves .0-.3 of every subnet).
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

resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = false

  tags = { Name = "${var.project_name}-vpc" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${var.project_name}-igw" }
}

# ---------------------------------------------------------------------------
# Subnets
#   edge      : public, holds only the gateway/NIDS (SSH jump host, NAT)
#   attacker  : private, the attacker VM (its only path to the target is the gateway)
#   monitored : private, target server (all attack traffic crosses the NIDS)
#   mgmt      : private, SOC components (Wazuh, Splunk, Grafana)
# ---------------------------------------------------------------------------
resource "aws_subnet" "edge" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = var.edge_subnet_cidr
  availability_zone       = local.az
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.project_name}-edge" }
}

resource "aws_subnet" "attacker" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = var.attacker_subnet_cidr
  availability_zone = local.az
  tags              = { Name = "${var.project_name}-attacker" }
}

resource "aws_subnet" "monitored" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = var.monitored_subnet_cidr
  availability_zone = local.az
  tags              = { Name = "${var.project_name}-monitored" }
}

resource "aws_subnet" "mgmt" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = var.mgmt_subnet_cidr
  availability_zone = local.az
  tags              = { Name = "${var.project_name}-mgmt" }
}

# ---------------------------------------------------------------------------
# Route tables
# ---------------------------------------------------------------------------
resource "aws_route_table" "edge" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${var.project_name}-edge" }
}

resource "aws_route" "edge_default" {
  route_table_id         = aws_route_table.edge.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.lab.id
}

resource "aws_route_table_association" "edge" {
  subnet_id      = aws_subnet.edge.id
  route_table_id = aws_route_table.edge.id
}

resource "aws_route_table" "monitored" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${var.project_name}-monitored" }
}

# The VPC "local" route would let the attacker reach the target directly and
# skip the sensor. A route MORE SPECIFIC than the local route, pointing at the
# gateway's network interface, overrides it in both directions, so every
# attacker <-> target packet crosses the gateway (and Suricata/Zeek).
resource "aws_route_table" "attacker" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${var.project_name}-attacker" }
}

resource "aws_route" "attacker_to_monitored" {
  route_table_id         = aws_route_table.attacker.id
  destination_cidr_block = var.monitored_subnet_cidr
  network_interface_id   = aws_network_interface.gateway_att.id

  depends_on = [aws_network_interface_attachment.gateway_att]
}

resource "aws_route" "attacker_default" {
  count                  = var.egress_enabled ? 1 : 0
  route_table_id         = aws_route_table.attacker.id
  destination_cidr_block = "0.0.0.0/0"
  network_interface_id   = aws_network_interface.gateway_att.id

  depends_on = [aws_network_interface_attachment.gateway_att]
}

resource "aws_route_table_association" "attacker" {
  subnet_id      = aws_subnet.attacker.id
  route_table_id = aws_route_table.attacker.id
}

# Replies to the attacker must go back through the gateway, otherwise the NIDS
# would only see half of each conversation.
resource "aws_route" "monitored_to_attacker" {
  route_table_id         = aws_route_table.monitored.id
  destination_cidr_block = var.attacker_subnet_cidr
  network_interface_id   = aws_network_interface.gateway_mon.id

  depends_on = [aws_network_interface_attachment.gateway_mon]
}

# Optional physical attacker (WireGuard): same requirement for its tunnel range.
resource "aws_route" "monitored_to_tunnel" {
  count                  = var.enable_wireguard ? 1 : 0
  route_table_id         = aws_route_table.monitored.id
  destination_cidr_block = var.wg_tunnel_cidr
  network_interface_id   = aws_network_interface.gateway_mon.id

  depends_on = [aws_network_interface_attachment.gateway_mon]
}

resource "aws_route" "monitored_default" {
  count                  = var.egress_enabled ? 1 : 0
  route_table_id         = aws_route_table.monitored.id
  destination_cidr_block = "0.0.0.0/0"
  network_interface_id   = aws_network_interface.gateway_mon.id

  depends_on = [aws_network_interface_attachment.gateway_mon]
}

resource "aws_route_table_association" "monitored" {
  subnet_id      = aws_subnet.monitored.id
  route_table_id = aws_route_table.monitored.id
}

resource "aws_route_table" "mgmt" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${var.project_name}-mgmt" }
}

# The gateway has no network interface in the management subnet: the
# management hosts send their internet traffic to the gateway's primary
# interface, which NATs it, and the gateway reaches Splunk over the VPC local
# route (the security groups still decide who may talk to whom).
resource "aws_route" "mgmt_default" {
  count                  = var.egress_enabled ? 1 : 0
  route_table_id         = aws_route_table.mgmt.id
  destination_cidr_block = "0.0.0.0/0"
  network_interface_id   = aws_instance.gateway.primary_network_interface_id
}

resource "aws_route_table_association" "mgmt" {
  subnet_id      = aws_subnet.mgmt.id
  route_table_id = aws_route_table.mgmt.id
}
