variable "region" {
  description = "AWS region."
  type        = string
  default     = "eu-west-1"
}

variable "project_name" {
  description = "Prefix used for resource names and tags."
  type        = string
  default     = "soc-lab"
}

# ---------------------------------------------------------------------------
# Access control: who may reach the lab from the internet
# ---------------------------------------------------------------------------
variable "operator_cidr" {
  description = "Public IP (as a /32) of the machine running Terraform/Ansible. Only this address may SSH to the gateway. Get it with: curl -s https://checkip.amazonaws.com"
  type        = string

  validation {
    condition     = can(cidrhost(var.operator_cidr, 0)) && !contains(["0.0.0.0/0", "::/0"], var.operator_cidr)
    error_message = "operator_cidr must be a valid CIDR and must not be 0.0.0.0/0."
  }
}

variable "attacker_cidr" {
  description = "Public IP (as a /32) of the physical attacker machine. Only this address may reach the WireGuard port. Defaults to operator_cidr when null."
  type        = string
  default     = null

  validation {
    condition     = var.attacker_cidr == null ? true : (can(cidrhost(var.attacker_cidr, 0)) && !contains(["0.0.0.0/0", "::/0"], var.attacker_cidr))
    error_message = "attacker_cidr must be a valid CIDR and must not be 0.0.0.0/0."
  }
}

variable "ssh_public_key_path" {
  description = "Path to the SSH public key installed on all instances (dedicated lab key recommended)."
  type        = string
  default     = "~/.ssh/soc-lab.pub"
}

variable "kali_wg_public_key" {
  description = "WireGuard PUBLIC key of the attacker machine (output of: wg pubkey < privatekey). The private key never leaves the attacker machine."
  type        = string

  validation {
    condition     = length(var.kali_wg_public_key) == 44
    error_message = "A WireGuard public key is a 44-character base64 string."
  }
}

# ---------------------------------------------------------------------------
# Network plan
# ---------------------------------------------------------------------------
variable "vpc_cidr" {
  type    = string
  default = "192.168.0.0/16"
}

variable "edge_subnet_cidr" {
  description = "Public subnet holding only the gateway/NIDS."
  type        = string
  default     = "192.168.1.0/24"
}

variable "monitored_subnet_cidr" {
  description = "Monitored network (target server lives here)."
  type        = string
  default     = "192.168.10.0/24"
}

variable "mgmt_subnet_cidr" {
  description = "SOC management network (Wazuh, Splunk, Grafana)."
  type        = string
  default     = "192.168.20.0/24"
}

variable "wg_tunnel_cidr" {
  description = "Address range of the WireGuard tunnel (gateway = .1, attacker = .2)."
  type        = string
  default     = "10.99.0.0/24"
}

variable "wg_port" {
  type    = number
  default = 51820
}

# ---------------------------------------------------------------------------
# Sizing
# ---------------------------------------------------------------------------
variable "instance_types" {
  description = "EC2 instance type per role. Splunk needs >= 8 GB RAM, Wazuh Manager and the NIDS >= 4 GB."
  type        = map(string)
  default = {
    gateway = "t3.medium" # WireGuard + NAT + Suricata + Zeek (4 GB)
    target  = "t3.small"
    wazuh   = "t3.medium"
    splunk  = "t3.large"
    grafana = "t3.small"
  }
}

variable "root_volume_gb" {
  type = map(number)
  default = {
    gateway = 40
    target  = 20
    wazuh   = 30
    splunk  = 60
    grafana = 20
  }
}

# ---------------------------------------------------------------------------
# Lockdown switch
# ---------------------------------------------------------------------------
variable "egress_enabled" {
  description = "true  = private hosts can reach the internet through the gateway (needed to install packages). false = lab fully isolated (use for attack tests)."
  type        = bool
  default     = true
}
