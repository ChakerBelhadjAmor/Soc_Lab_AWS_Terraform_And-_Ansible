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
# Gateway / NIDS : WireGuard server, NAT, Suricata, Zeek, Splunk UF
#   ens-primary : edge subnet (public IP)      - WireGuard endpoint, SSH jump
#   2nd ENI     : monitored subnet             - forwards attacker <-> target
#   3rd ENI     : management subnet            - log shipping, NAT for mgmt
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

resource "aws_network_interface" "gateway_mgmt" {
  subnet_id         = aws_subnet.mgmt.id
  private_ips       = [local.ips.gateway_mgmt]
  security_groups   = [aws_security_group.role["gateway"].id]
  source_dest_check = false

  tags = { Name = "${var.project_name}-gateway-mgmt" }
}

resource "aws_network_interface_attachment" "gateway_mgmt" {
  instance_id          = aws_instance.gateway.id
  network_interface_id = aws_network_interface.gateway_mgmt.id
  device_index         = 2
}

# Stable public address (survives stop/start). Billed ~ $0.005/h like any public IPv4.
resource "aws_eip" "gateway" {
  domain   = "vpc"
  instance = aws_instance.gateway.id

  tags = { Name = "${var.project_name}-gateway" }

  depends_on = [aws_internet_gateway.lab]
}

# ---------------------------------------------------------------------------
# Private hosts (single ENI, no public IP)
# ---------------------------------------------------------------------------
locals {
  private_hosts = {
    target  = { subnet = aws_subnet.monitored.id, ip = local.ips.target }
    wazuh   = { subnet = aws_subnet.mgmt.id, ip = local.ips.wazuh }
    splunk  = { subnet = aws_subnet.mgmt.id, ip = local.ips.splunk }
    grafana = { subnet = aws_subnet.mgmt.id, ip = local.ips.grafana }
  }
}

resource "aws_instance" "private" {
  for_each = local.private_hosts

  ami                         = local.ami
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
    aws_route.monitored_to_tunnel,
  ]
}
