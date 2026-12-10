variable "location" {
  description = "Azure region."
  type        = string
  default     = "westeurope"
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
  description = "Public IP (as a /32) of the machine running Terraform/Ansible. Only this address may SSH to the gateway. Get it with: curl -s https://checkip.amazonaws.com (or any \"what is my ip\" site; this has nothing to do with AWS, it is just a convenient public endpoint)."
  type        = string

  validation {
    condition     = can(cidrhost(var.operator_cidr, 0)) && !contains(["0.0.0.0/0", "::/0"], var.operator_cidr)
    error_message = "operator_cidr must be a valid CIDR and must not be 0.0.0.0/0."
  }
}

variable "attacker_cidr" {
  description = "Only used when enable_wireguard = true. Public IP (as a /32) of the physical attacker machine; only this address may reach the WireGuard port. Defaults to operator_cidr when null."
  type        = string
  default     = null

  validation {
    condition     = var.attacker_cidr == null ? true : (can(cidrhost(var.attacker_cidr, 0)) && !contains(["0.0.0.0/0", "::/0"], var.attacker_cidr))
    error_message = "attacker_cidr must be a valid CIDR and must not be 0.0.0.0/0."
  }
}

variable "ssh_public_key_path" {
  description = "Path to the SSH public key installed on all VMs (dedicated lab key recommended)."
  type        = string
  default     = "~/.ssh/soc-lab.pub"
}

variable "enable_wireguard" {
  description = "false (default) = the only attacker is the attacker VM inside the VNet. true = ALSO accept a physical attacker machine through a WireGuard tunnel (requires kali_wg_public_key)."
  type        = bool
  default     = false
}

variable "kali_wg_public_key" {
  description = "Only used when enable_wireguard = true. WireGuard PUBLIC key of the physical attacker machine (output of: wg pubkey < privatekey). The private key never leaves that machine."
  type        = string
  default     = ""

  validation {
    condition     = var.kali_wg_public_key == "" || length(var.kali_wg_public_key) == 44
    error_message = "A WireGuard public key is a 44-character base64 string."
  }
}

# ---------------------------------------------------------------------------
# Network plan
# ---------------------------------------------------------------------------
variable "vnet_cidr" {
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

variable "attacker_subnet_cidr" {
  description = "Attacker network (the attacker VM lives here). Its only path to the target is through the gateway."
  type        = string
  default     = "192.168.30.0/24"
}

variable "wg_tunnel_cidr" {
  description = "Only used when enable_wireguard = true. Address range of the WireGuard tunnel (gateway = .1, attacker = .2)."
  type        = string
  default     = "10.99.0.0/24"
}

variable "wg_port" {
  description = "Only used when enable_wireguard = true."
  type        = number
  default     = 51820
}

# ---------------------------------------------------------------------------
# Sizing
#
# The gateway needs a VM size that supports at least 3 NICs (it has one per
# subnet it touches: edge, monitored, attacker). Confirm with:
#   az vm list-skus --location <location> --size Standard_D4s_v3 --resource-type virtualMachines \
#     --query "[].capabilities[?name=='MaxNetworkInterfaces']" -o table
# before resizing it. Splunk needs >= 8 GB RAM, Wazuh Manager and the NIDS >= 4 GB.
# ---------------------------------------------------------------------------
variable "vm_sizes" {
  description = "Azure VM size per role."
  type        = map(string)
  default = {
    gateway  = "Standard_D4s_v3" # 4 vCPU / 16 GB; supports >= 3 NICs
    attacker = "Standard_B2s"    # 2 vCPU / 4 GB
    target   = "Standard_B2s"
    wazuh    = "Standard_B2s"
    splunk   = "Standard_D2s_v3" # 2 vCPU / 8 GB
    grafana  = "Standard_B2s"
  }
}

variable "root_volume_gb" {
  type = map(number)
  default = {
    gateway  = 40
    attacker = 30
    target   = 20
    wazuh    = 30
    splunk   = 60
    grafana  = 20
  }
}

# ---------------------------------------------------------------------------
# Attacker VM image
# ---------------------------------------------------------------------------
variable "attacker_image_id" {
  description = "Azure Resource Manager image ID of the attacker VM. null (default) = Ubuntu 24.04 with the Kali tools installed from apt by Ansible. To use the real Kali Linux image, find it in Azure Marketplace (search \"Kali Linux\", accept its terms with `az vm image terms accept`), then set its image ID here and attacker_ssh_user = \"kali\"."
  type        = string
  default     = null
}

variable "attacker_ssh_user" {
  description = "SSH admin username of the attacker image (ubuntu for the default image, kali for the Kali Marketplace image)."
  type        = string
  default     = "ubuntu"
}

# ---------------------------------------------------------------------------
# Lockdown switch
# ---------------------------------------------------------------------------
variable "egress_enabled" {
  description = "true  = private hosts can reach the internet through the gateway (needed to install packages). false = lab fully isolated, including the attacker VM (use for attack tests). Unlike a route you simply remove, Azure subnets get direct internet access by default, so this toggle always installs an explicit route (via the gateway, or a None/blackhole route when locked down)."
  type        = bool
  default     = true
}
