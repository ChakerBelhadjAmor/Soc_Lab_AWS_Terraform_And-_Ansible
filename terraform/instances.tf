data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
}

resource "aws_key_pair" "lab" {
  key_name   = "${var.project_name}-key"
  public_key = file(pathexpand(var.ssh_public_key_path))
}

locals {
  ami = data.aws_ssm_parameter.ubuntu.value
}

# ---------------------------------------------------------------------------
# Gateway / NIDS : router + NAT between the attacker and the target, Suricata,
# Zeek, Splunk UF (and the optional WireGuard endpoint)
#   primary ENI : edge subnet (public IP)      - SSH jump host, NAT to the internet
#   2nd ENI     : monitored subnet             - toward the target
#   3rd ENI     : attacker subnet              - from the attacker VM
# (t3.medium allows exactly 3 network interfaces)
# ---------------------------------------------------------------------------
resource "aws_instance" "gateway" {
  ami                    = local.ami
  instance_type          = var.instance_types["gateway"]
  key_name               = aws_key_pair.lab.key_name
  subnet_id              = aws_subnet.edge.id
  private_ip             = local.ips.gateway_edge
  vpc_security_group_ids = [aws_security_group.role["gateway"].id]
  source_dest_check      = false # required: the instance forwards/NATs packets

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_size = var.root_volume_gb["gateway"]
    volume_type = "gp3"
    encrypted   = true
  }

  tags = { Name = "${var.project_name}-gateway", Role = "gateway" }

  depends_on = [aws_internet_gateway.lab]
}

resource "aws_network_interface" "gateway_mon" {
  subnet_id         = aws_subnet.monitored.id
  private_ips       = [local.ips.gateway_mon]
  security_groups   = [aws_security_group.role["gateway"].id]
  source_dest_check = false

  tags = { Name = "${var.project_name}-gateway-monitored" }
}

resource "aws_network_interface_attachment" "gateway_mon" {
  instance_id          = aws_instance.gateway.id
  network_interface_id = aws_network_interface.gateway_mon.id
  device_index         = 1
}

resource "aws_network_interface" "gateway_att" {
  subnet_id         = aws_subnet.attacker.id
  private_ips       = [local.ips.gateway_att]
  security_groups   = [aws_security_group.role["gateway"].id]
  source_dest_check = false

  tags = { Name = "${var.project_name}-gateway-attacker" }
}

resource "aws_network_interface_attachment" "gateway_att" {
  instance_id          = aws_instance.gateway.id
  network_interface_id = aws_network_interface.gateway_att.id
  device_index         = 2
}

# Stable public address (survives stop/start). Billed ~ $0.005/h like any public IPv4.
resource "aws_eip" "gateway" {
  domain = "vpc"
  # The gateway has several network interfaces: bind the address to the primary one.
  network_interface = aws_instance.gateway.primary_network_interface_id

  tags = { Name = "${var.project_name}-gateway" }

  depends_on = [aws_internet_gateway.lab]
}

# ---------------------------------------------------------------------------
# Private hosts (single ENI, no public IP), including the attacker VM
# ---------------------------------------------------------------------------
locals {
  private_hosts = {
    attacker = { subnet = aws_subnet.attacker.id, ip = local.ips.attacker, ami = coalesce(var.attacker_ami, local.ami) }
    target   = { subnet = aws_subnet.monitored.id, ip = local.ips.target, ami = local.ami }
    wazuh    = { subnet = aws_subnet.mgmt.id, ip = local.ips.wazuh, ami = local.ami }
    splunk   = { subnet = aws_subnet.mgmt.id, ip = local.ips.splunk, ami = local.ami }
    grafana  = { subnet = aws_subnet.mgmt.id, ip = local.ips.grafana, ami = local.ami }
  }
}

resource "aws_instance" "private" {
  for_each = local.private_hosts

  ami                         = each.value.ami
  instance_type               = var.instance_types[each.key]
  key_name                    = aws_key_pair.lab.key_name
  subnet_id                   = each.value.subnet
  private_ip                  = each.value.ip
  vpc_security_group_ids      = [aws_security_group.role[each.key].id]
  associate_public_ip_address = false

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_size = var.root_volume_gb[each.key]
    volume_type = "gp3"
    encrypted   = true
  }

  tags = { Name = "${var.project_name}-${each.key}", Role = each.key }

  # Routes (NAT through the gateway) must exist before first boot/provisioning.
  depends_on = [
    aws_route.monitored_default,
    aws_route.mgmt_default,
    aws_route.attacker_default,
    aws_route.attacker_to_monitored,
    aws_route.monitored_to_attacker,
    aws_route.monitored_to_tunnel,
  ]
}
