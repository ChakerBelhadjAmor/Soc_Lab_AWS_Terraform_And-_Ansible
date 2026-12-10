# SOC Lab on Azure

Build a complete Security Operations Center lab on plain Azure VMs with
**Terraform** and **Ansible**, using only free and open-source tools (no
managed Azure security services), then attack it from an **attacker VM inside
the same virtual network** (optionally also from your own physical machine
over WireGuard) and watch the detections appear in Splunk and Grafana.

| Layer | Tool |
|---|---|
| Network IDS | Suricata (signatures) and Zeek (protocol metadata) |
| Host IDS | Wazuh manager and agent |
| SIEM | Splunk Enterprise (evaluation / free license) |
| Dashboards | Grafana OSS (Infinity data source on the Splunk REST API) |
| Attacker | An attacker VM in the VNet (Ubuntu with the Kali tools, or the real Kali image); optionally a physical machine over WireGuard |
| Provisioning | Terraform (infrastructure) and Ansible (configuration) |

## Contents

1. [How it works](#1-how-it-works)
2. [Security model](#2-security-model)
3. [Before you start](#3-before-you-start)
4. [Passwords and accounts](#4-passwords-and-accounts)
5. [Deploy on Azure: step-by-step](#5-deploy-on-azure-step-by-step)
6. [Running the project on Windows](#6-running-the-project-on-windows)
7. [Attack the lab](#7-attack-the-lab)
8. [Optional: attack from a physical machine](#8-optional-attack-from-a-physical-machine-wireguard)
9. [Verify it works](#9-verify-it-works)
10. [Day-to-day operations](#10-day-to-day-operations)
11. [Destroy everything](#11-destroy-everything)
12. [Configuration reference](#12-configuration-reference)
13. [Troubleshooting](#13-troubleshooting)
14. [Repository layout](#14-repository-layout)
15. [Status and known limits](#15-status-and-known-limits)
16. [Contributing and publishing safely](#16-contributing-and-publishing-safely)

> **Authorized use only.** Attack only the instances this repository deploys,
> in your own Azure subscription. Never aim the attack tools at any other
> system. Microsoft's Universal License Terms / Acceptable Use Policy permits
> security testing of your own resources but prohibits denial-of-service and
> flooding: keep any DoS test tiny and brief, or skip it. You are responsible
> for complying with Microsoft's policies and with any rules of your school,
> employer or lab.

---

## 1. How it works

```
                                 Azure VNet 192.168.0.0/16
 ┌──────────────────────────────────────────────────────────────────────────────────────┐
 │  edge subnet 192.168.1.0/24 (public)                                                 │
 │   ┌────────────────────────────────────────────────────────────┐                     │
 │   │ GATEWAY / NIDS (Public IP)  =  router + NAT + sensor       │◀── SSH 22 (operator │
 │   │ nftables · Suricata · Zeek · Splunk UF                     │     IP only)        │
 │   └───────▲───────────────────────────┬────────────────────────┘                     │
 │           │ NIC 192.168.30.11         │ NIC 192.168.10.11                            │
 │  attacker subnet 192.168.30.0/24      │  monitored subnet 192.168.10.0/24            │
 │   ┌───────┴──────────┐                ▼   ┌──────────────────┐                       │
 │   │ ATTACKER VM  .20 │── attacks ──────▶  │ TARGET  .20      │                       │
 │   │ nmap hydra nikto │   (only through    │ Apache·DVWA·SSH  │                       │
 │   │ sqlmap hping3    │    the gateway)    │ Wazuh agent      │                       │
 │   └──────────────────┘                    └─────────┬────────┘                       │
 │                                                     │ 1514/1515                      │
 │  management subnet 192.168.20.0/24                  ▼                                │
 │   ┌──────────────────────────────────────────────────────────────────┐               │
 │   │ Wazuh manager .10 (+UF) ──▶ Splunk .30 ◀── Grafana .40           │               │
 │   └──────────────────────────────────────────────────────────────────┘               │
 └──────────────────────────────────────────────────────────────────────────────────────┘
   optional:  physical machine ═ WireGuard (UDP 51820, its IP only) ═▶ gateway
```

A diagram you can import into [eraser.io](https://www.eraser.io) is in
[`docs/architecture.eraser`](docs/architecture.eraser) (also
[`docs/architecture-simple.eraser`](docs/architecture-simple.eraser) for a
plain "what runs where" version).

**Why the gateway is inline.** Azure does not allow promiscuous mode or
mirrored (SPAN) ports on a plain virtual network. Instead, the attacker and
the target sit in different subnets and the gateway is the only router
between them. A route in each subnet's route table, **more specific than the
VNet's built-in default reachability**, points at the gateway's private IP, so
the attacker cannot reach the target directly: every attack packet and every
reply crosses the sensor, and Suricata and Zeek see both directions of every
conversation. The gateway does **not** NAT attack traffic, so the logs show
the attacker's real address (`192.168.30.20`).

**Telemetry pipeline**

```
Suricata eve.json ─┐
Zeek JSON logs ────┴─▶ Splunk UF (gateway) ──┐ TLS 1.2 + client cert
                                              ├──▶ Splunk :9997 ──▶ indexes ──▶ Splunk Web :8000
Wazuh agent ─▶ Wazuh manager ─▶ Splunk UF ────┘                         │
                                                         Grafana ◀── REST API :8089
```

Splunk indexes: `nids_suricata`, `nids_zeek`, `hids_wazuh`.

| Host | Private IP | Subnet | Role |
|---|---|---|---|
| gateway | 192.168.1.11 (edge), .10.11 (monitored), .30.11 (attacker) | edge, monitored, attacker | NAT, router, Suricata, Zeek, Splunk UF, SSH jump host |
| attacker | 192.168.30.20 | attacker | Attack tools (nmap, hydra, nikto, sqlmap, hping3) |
| target | 192.168.10.20 | monitored | Apache + DVWA + SSH (intentionally weak), Wazuh agent |
| wazuh | 192.168.20.10 | mgmt | Wazuh manager, Splunk UF |
| splunk | 192.168.20.30 | mgmt | Splunk Enterprise |
| grafana | 192.168.20.40 | mgmt | Grafana |

## 2. Security model

The lab applies zero-trust ideas wherever they are cheap to apply:

1. **TLS on the SOC side.** Splunk forwarding (9997) uses TLS 1.2 with
   **mutual** authentication: every forwarder has its own client certificate and
   Splunk accepts only those names. Splunk Web, the Splunk management API and
   Grafana are HTTPS-only. Certificates come from a throw-away lab CA that
   Ansible generates locally (`ansible/artifacts/pki`, never committed). Wazuh
   agent traffic is encrypted by Wazuh, and enrolment requires a password.
2. **A "who can talk to whom" matrix, not an open management subnet.** One
   network security group (NSG) per role, with Application Security Groups
   (ASGs) standing in for "traffic from role X" the way an AWS
   security-group reference would.
   [`terraform/security_groups.tf`](terraform/security_groups.tf) lists every
   allowed flow (source, destination, port) and generates the rules from it.
   Anything not listed is denied - including a deliberate override of Azure's
   own permissive defaults (see the comment at the top of that file: Azure
   NSGs allow all VNet-internal and all outbound-internet traffic unless you
   say otherwise, unlike AWS security groups, so this repo adds an explicit
   deny-by-default rule per role to restore the intended posture).
3. **Role-based users, no shared admin.** Splunk: `splunk_admin` (renamed),
   `soc_analyst` (search and schedule alerts on the SOC indexes only) and
   `svc_grafana` (search only, used by Grafana's data source). Grafana:
   `grafana_admin`, `soc_analyst` (Editor), `soc_viewer` (Viewer); sign-up
   disabled. No default `admin` account exists. All passwords are random and
   stay on your machine (see [section 4](#4-passwords-and-accounts)).
4. **A contained attacker.** The attacker VM has no public IP and is reachable
   only over SSH from the gateway. Its NSG lets it send only the attack ports
   (22, 80, ICMP) toward the monitored subnet as far as the *target* is
   concerned, the gateway's firewall forwards only attacker-to-monitored
   traffic, and the management subnet (Wazuh, Splunk, Grafana) is unreachable
   from it. The only internet-facing port is SSH 22 on the gateway, limited to
   your IP.
5. **A host firewall on the gateway.** nftables `input` defaults to drop: only
   loopback, established flows, DHCP, SSH on the edge interface and ping are
   accepted, so the attacker cannot reach the gateway's own services.
6. **Optional WireGuard** (section 8): keyed peer, split tunnel to the monitored
   subnet only, private keys generated on the physical machine and never stored
   in Terraform state or this repository.

Not covered: SSO/MFA, device-posture checks, per-request authorization between
services beyond TLS and NSGs, high availability (one region, no availability
zones, one VM per role).

## 3. Before you start

### Requirements

| Where | What |
|---|---|
| Workstation (runs Terraform/Ansible) | Terraform ≥ 1.5, Ansible ≥ 2.15 with `ansible-galaxy`, the Azure CLI (`az`), `jq`, `openssl`, `make`, an SSH client, Linux or macOS - **on Windows, see [section 6](#6-running-the-project-on-windows): you need WSL2**, Ansible does not run on native Windows |
| Azure subscription | Any subscription able to create a resource group, virtual network, NSGs, public IP and VMs. A free/trial subscription works. **Never store credentials in this repository** - this project authenticates via your own interactive `az login` session, nothing is written to disk by Terraform. |
| Splunk | No account needed to run, but you must copy two download URLs from splunk.com (step 5 of section 5). Downloading Splunk means you accept its license terms. |
| Physical attacker (optional) | Only for [section 8](#8-optional-attack-from-a-physical-machine-wireguard): Linux with WireGuard tools (`wg`, `wg-quick`) and the attack tools |

### Cost

Everything is free software; you pay only for Azure resources. Defaults:

| Host | VM size | RAM | NICs |
|---|---|---|---|
| gateway / NIDS | Standard_D4s_v3 | 16 GB | 3 (needs a size that supports ≥ 3 NICs) |
| attacker | Standard_B2s | 4 GB | 1 |
| target | Standard_B2s | 4 GB | 1 |
| wazuh | Standard_B2s | 4 GB | 1 |
| splunk | Standard_D2s_v3 | 8 GB | 1 |
| grafana | Standard_B2s | 4 GB | 1 |

Prices vary by region; check the
[Azure pricing calculator](https://azure.microsoft.com/pricing/calculator/)
for your `location`. As a rough order of magnitude expect somewhere around
US$0.40-0.60 per hour while everything runs, plus a small amount for the
public IP (Standard SKU, a few cents/day) and the OS disks. A new Azure
account may have free credits - check your subscription's offer. VM sizes are
a Terraform variable ([reference](#12-configuration-reference)). **Stop or
destroy the lab when you are not using it** - see
[section 10](#10-day-to-day-operations).

### The attacker image

By default the attacker VM is **Ubuntu 24.04 with the Kali tools installed from
apt** (nmap, hydra, nikto, sqlmap, hping3, wordlists): nothing to subscribe to.
To use the real Kali Linux image instead, find it in the Azure Marketplace,
accept its legal terms once (`az vm image terms accept --urn <urn>`), then set
`attacker_image_id` and `attacker_ssh_user = "kali"` in `terraform.tfvars`.

## 4. Passwords and accounts

Every account this lab creates, and where its password lives:

| Account | Where it's used | Password |
|---|---|---|
| Your Azure identity | `az login` (once per session, browser or device-code flow) | Whatever you already use to sign in to Azure. **Nothing Azure-related is stored by this repo** - Terraform reads your already-authenticated CLI session. |
| SSH key pair | Logging in to every VM; Ansible; `make attacker`/`make tunnel` | You generate it (`ssh-keygen`, [section 5](#5-deploy-on-azure-step-by-step) step 1). No password unless you add a passphrase yourself. The private key never leaves your machine. |
| `splunk_admin` | Splunk Web administration | Random, generated by `make secrets` into `ansible/group_vars/all/vault.yml` (gitignored) |
| `soc_analyst` (Splunk) | Day-to-day searching, alerts | Same file as above |
| `svc_grafana` (Splunk) | Service account Grafana's data source uses; search-only | Same file as above |
| `grafana_admin` | Grafana administration | Same file as above |
| `soc_analyst` (Grafana) | Editing dashboards | Same file as above |
| `soc_viewer` (Grafana) | Read-only dashboards | Same file as above |
| Wazuh agent enrolment | Internal only (agent ↔ manager), not a login | Same file as above (`wazuh_authd_password`) |
| `victim` (target SSH) | **Intentionally weak**, the point of scenario S2 | `target_weak_password` in `ansible/group_vars/all/main.yml`, in plain text on purpose |
| DVWA `admin` | DVWA's own web login | `password` - DVWA's hardcoded default, not something this repo sets |

To see the real generated passwords after `make secrets`:

```bash
cat ansible/group_vars/all/vault.yml
```

`make secrets --force` would generate new ones (the Splunk/Grafana accounts
already created keep their old password until you re-run `make provision`).

## 5. Deploy on Azure: step-by-step

### Step 1. Install the tools and sign in to Azure

On Linux or macOS (Windows: do all of this inside WSL2, see
[section 6](#6-running-the-project-on-windows)):

```bash
# Azure CLI (see https://learn.microsoft.com/cli/azure/install-azure-cli for your OS if this doesn't fit)
curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash      # Debian/Ubuntu
# brew install azure-cli                                     # macOS

# Terraform and Ansible, however you normally install them, e.g.:
sudo apt install -y ansible jq openssl make
# Terraform: https://developer.hashicorp.com/terraform/install

az login              # opens a browser (or prints a device code) to sign in
az account show       # confirms which subscription you are using
```

If you have more than one subscription, pick the right one:
`az account set --subscription "<name-or-id>"`.

### Step 2. Clone and create the SSH key

```bash
git clone <repository-url> soc-lab-aws
cd soc-lab-aws
ssh-keygen -t ed25519 -f ~/.ssh/soc-lab -C soc-lab
```

Use a dedicated key for the lab. Terraform uploads only the public half.

### Step 3. Configure Terraform

```bash
cp terraform/terraform.tfvars.example terraform/terraform.tfvars
$EDITOR terraform/terraform.tfvars
```

| Variable | Value |
|---|---|
| `operator_cidr` | Your workstation's public IP as `/32` (`curl -s https://checkip.amazonaws.com` - this is just a convenient "what is my IP" endpoint, unrelated to which cloud you deploy to). Only this address may SSH to the gateway. |
| `ssh_public_key_path` | `~/.ssh/soc-lab.pub` unless you used another name |
| `location` | Your preferred Azure region, e.g. `westeurope`, `francecentral`, `eastus` |

`0.0.0.0/0` is rejected on purpose. Your public IP changes? Update
`operator_cidr` and run `make up` again.

### Step 4. Build the infrastructure

```bash
make init
make up            # read the plan, then type "yes"
```

This creates the resource group, virtual network, four subnets, route
tables, the NSG/ASG matrix, six VMs and a public IP, and writes
`ansible/inventory/hosts.yml` (gitignored: it contains the public IP). Wait
about two minutes for the VMs to boot.

### Step 5. Generate secrets and install Ansible collections

```bash
make secrets       # random passwords -> ansible/group_vars/all/vault.yml (gitignored)
make deps          # installs the Ansible collections
```

### Step 6. Configure the hosts

Splunk has no stable "latest" download URL. On splunk.com open the
**Splunk Enterprise** and the **Universal Forwarder** download pages, choose
Linux `.deb`, click *Download via Command Line (wget)* and copy each URL into a
new, gitignored file:

```bash
cat > ansible/group_vars/all/zz-local.yml <<'EOF'
---
splunk_deb_url: "https://download.splunk.com/products/splunk/releases/..."
splunk_uf_deb_url: "https://download.splunk.com/products/universalforwarder/releases/..."
EOF
```

Then provision (the gateway is used as an SSH jump host, so load your key into
the agent first):

```bash
eval "$(ssh-agent)" && ssh-add ~/.ssh/soc-lab
make provision
```

It takes roughly 20-30 minutes and is idempotent: if it fails, fix the cause
and run it again.

### Step 7. Isolate the lab

Installing packages required internet access through the gateway. Remove it
before attacking so the whole lab, attacker included, is isolated:

```bash
make lockdown      # installs a None/blackhole route on the private subnets instead of one via the gateway
```

`make unlock` restores it (needed if you run `make provision` again).

### Step 8. Open Splunk and Grafana

```bash
make tunnel        # SSH port-forwards through the gateway; leave it running
```

| UI | URL | Accounts |
|---|---|---|
| Splunk | https://localhost:8000 | `splunk_admin` or `soc_analyst` |
| Grafana | https://localhost:3000 | `grafana_admin`, `soc_analyst` or `soc_viewer` |

Passwords are in `ansible/group_vars/all/vault.yml`
([section 4](#4-passwords-and-accounts)). The browser will warn about the
lab's private CA: import `ansible/artifacts/pki/ca.crt` or accept the warning.

### Quick reference (once you know the tools)

```bash
az login
ssh-keygen -t ed25519 -f ~/.ssh/soc-lab -C soc-lab

cp terraform/terraform.tfvars.example terraform/terraform.tfvars   # set operator_cidr, location
make init && make up                                         # build Azure infrastructure
make secrets && make deps                                    # passwords + Ansible collections
$EDITOR ansible/group_vars/all/zz-local.yml                  # Splunk download URLs
eval "$(ssh-agent)" && ssh-add ~/.ssh/soc-lab
make provision                                               # ~20-30 minutes
make lockdown                                                # cut internet egress
make tunnel                                                  # Splunk/Grafana in your browser (new terminal)
make attacker                                                # shell on the attacker VM, then attack (section 7)
make destroy && make clean                                   # tear down
```

## 6. Running the project on Windows

**Ansible does not run on native Windows.** The only supported way to run
this project on a Windows machine is **WSL2** (Windows Subsystem for Linux) -
Terraform and Ansible run inside a real Linux environment that Windows hosts
for you, and your Windows browser can still reach `localhost:8000`/`:3000`
normally.

1. **Install WSL2.** In an elevated (Administrator) PowerShell:
   ```powershell
   wsl --install
   ```
   This installs Ubuntu by default. Reboot if asked to. First launch of the
   new "Ubuntu" app asks you to create a UNIX username and password - this
   account is local to WSL, unrelated to Windows or Azure.

2. **Install the tools inside WSL** (open the "Ubuntu" app, then run):
   ```bash
   sudo apt update
   sudo apt install -y make openssh-client jq git python3-pip ansible
   curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash

   # Terraform (HashiCorp's apt repo):
   wget -O- https://apt.releases.hashicorp.com/gpg | gpg --dearmor | sudo tee /usr/share/keyrings/hashicorp-archive-keyring.gpg >/dev/null
   echo "deb [signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" | sudo tee /etc/apt/sources.list.d/hashicorp.list
   sudo apt update && sudo apt install -y terraform
   ```

3. **Do everything else from inside WSL**, not from PowerShell or cmd.exe:
   generate the SSH key, clone the repo into WSL's own filesystem (e.g.
   `~/soc-lab-aws`, **not** a Windows path like `/mnt/c/Users/...` - it works,
   but is noticeably slower and can trip up file-permission-sensitive steps),
   then follow [section 5](#5-deploy-on-azure-step-by-step) from Step 1
   exactly as written.

4. **Browser access just works.** Modern WSL2 automatically forwards
   `localhost` between Windows and the WSL VM, so after `make tunnel` (run
   inside WSL) you open `https://localhost:8000` and `:3000` in your normal
   Windows browser (Edge, Chrome, Firefox) with no extra configuration. If
   that doesn't work on an older WSL version, run `wsl --update` in
   PowerShell, or fall back to a manual port proxy
   (`netsh interface portproxy add v4tov4 ...`) as a last resort.

5. Everything else in this README - `make` targets, troubleshooting, file
   paths - is identical once you are inside the WSL shell.

## 7. Attack the lab

Open a shell on the attacker VM (in another terminal):

```bash
make attacker      # ssh through the gateway; the login banner lists the commands below
```

Run everything from there, against `192.168.10.20`. Record the command and
start time of each scenario so you can measure detection delay. In the logs the
attacker appears as `192.168.30.20`.

**One-time DVWA setup.** DVWA needs its database created and a login session.
From the attacker VM (`T` is the target):

```bash
T=192.168.10.20
curl -s -c j -b j http://$T/dvwa/setup.php -o s.html
tok=$(grep -oP "user_token' value='\K[^']+" s.html)
curl -s -c j -b j -d "create_db=Create+/+Reset+Database&user_token=$tok" http://$T/dvwa/setup.php -o /dev/null
curl -s -c j -b j http://$T/dvwa/login.php -o l.html
tok=$(grep -oP "user_token' value='\K[^']+" l.html)
curl -s -c j -b j -d "username=admin&password=password&Login=Login&user_token=$tok" http://$T/dvwa/login.php -o /dev/null
grep PHPSESSID j     # the session id to use with sqlmap
```

(`admin` / `password` are DVWA's own defaults; the target is reachable only
from the attacker subnet.)

| # | Scenario | Command | Expected detection |
|---|---|---|---|
| S1 | Reconnaissance (T1046) | `nmap -sS -sV 192.168.10.20` | Suricata scan rule, Zeek `notice.log` / `conn.log` |
| S2 | SSH brute force (T1110) | `hydra -l victim -P /usr/share/wordlists/top10000.txt -t 4 ssh://192.168.10.20` | Wazuh authentication failures, Zeek `ssh.log` |
| S3 | Web attack (T1190) | `nikto -h http://192.168.10.20/dvwa/` then `sqlmap -u "http://192.168.10.20/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" --cookie="PHPSESSID=<id>; security=low" --batch --dbs` | Suricata web rules, Zeek `http.log`, Wazuh Apache logs |
| S4 | Post-compromise changes (T1136) | `ssh victim@192.168.10.20`, then `sudo useradd testuser` and edit a file under `/etc` | Wazuh file integrity and account-creation alerts |
| S5 | Optional, small (T1498) | `sudo hping3 -S -p 80 -i u20000 -c 500 192.168.10.20` | Suricata, Zeek |

The `victim` account's password is `target_weak_password` in
`ansible/group_vars/all/main.yml` (intentionally guessable, see
[section 4](#4-passwords-and-accounts)). For S4 you may need to add `victim`
to the `sudo` group on the target first.

The target's NSG opens only ports 22 and 80 and ICMP to the attacker, so other
ports show as *filtered* in nmap, but the sensor still sees every probe.

## 8. Optional: attack from a physical machine (WireGuard)

Skip this unless you also want to attack from your own machine. The physical
machine connects to the gateway over WireGuard; its traffic is decrypted on the
gateway, forwarded to the monitored subnet only, and inspected exactly like the
attacker VM's traffic. In the logs it appears as `10.99.0.2`.

1. On the physical machine (Linux with WireGuard tools):
   ```bash
   umask 077
   wg genkey | tee privatekey | wg pubkey > publickey
   cat publickey          # 44 characters. Only this PUBLIC key leaves the machine.
   ```
2. In `terraform/terraform.tfvars` set:
   ```hcl
   enable_wireguard   = true
   attacker_cidr      = "<that machine's public IP>/32"   # omit to reuse operator_cidr
   kali_wg_public_key = "<contents of publickey>"
   ```
3. `make up`, then `make provision` (this also writes `ansible/artifacts/kali-wg0.conf`).
4. Copy `kali-wg0.conf` to the physical machine, replace
   `REPLACE_WITH_YOUR_PRIVATE_KEY` with the contents of `privatekey`, then:
   ```bash
   sudo wg-quick up ./kali-wg0.conf
   sudo wg show                       # a "latest handshake" appears after the first packet
   ping -c2 192.168.10.20
   ```
5. Run the same scenarios as in section 7. Stop with `sudo wg-quick down ./kali-wg0.conf`.

The tunnel routes `192.168.10.0/24` on that machine: if your own LAN already
uses that range, change the subnet variables in `terraform/variables.tf` first.
A physical attacker attacking from outside Azure is a different setup from the
isolated lab: make sure that is allowed in your context.

## 9. Verify it works

Use this checklist, in order, to find where a failure is.

| Check | Command (where) | Expected |
|---|---|---|
| Attacker reaches target | `ping -c2 192.168.10.20` (attacker VM) | replies |
| Attacker cannot bypass the sensor | `ping 192.168.20.30` (attacker VM) | no reply (management subnet is blocked) |
| Sensor sees traffic | `sudo tcpdump -ni any host 192.168.30.20 and host 192.168.10.20` (gateway) | packets on both the attacker and the monitored interface |
| Suricata alerts | `sudo tail -f /var/log/suricata/eve.json \| jq 'select(.event_type=="alert")'` (gateway) | alerts during S1/S3 |
| Zeek logs | `ls /opt/zeek/logs/current` (gateway) | `conn.log`, `notice.log`, ... |
| Wazuh agent enrolled | `sudo /var/ossec/bin/agent_control -l` (wazuh host) | target `Active` |
| Forwarders connected | `sudo /opt/splunkforwarder/bin/splunk list forward-server` (gateway, wazuh host) | splunk `Active` |
| Data in Splunk | `index=nids_suricata OR index=nids_zeek OR index=hids_wazuh \| stats count by index` | three indexes with events |
| Grafana data source | Grafana → Connections → Data sources → Splunk → *Save & test* | success |

Useful starting searches: `index=nids_suricata event_type=alert`,
`index=nids_zeek sourcetype=zeek:json notice`, `index=hids_wazuh rule.level>=7`.
Correlation idea: the same `src_ip=192.168.30.20` in a Suricata scan alert and
then in Wazuh SSH failures within ten minutes.

Rules and policies to tune (re-run `make provision` after editing):

* `ansible/roles/suricata/files/local.rules`
* `ansible/roles/wazuh_manager/files/local_rules.xml` (test with `/var/ossec/bin/wazuh-logtest`)
* `ansible/roles/zeek/files/lab.zeek`

## 10. Day-to-day operations

**Pause to save money.** Stopping (deallocating) VMs stops compute billing
(disks and the public IP keep billing, a small amount). Everything is tagged
`Role=<name>`:

```bash
az vm deallocate --ids $(az vm list -g soc-lab-rg --query "[].id" -o tsv)
# later: az vm start --ids $(az vm list -g soc-lab-rg --query "[].id" -o tsv)
```

(`soc-lab-rg` is `${project_name}-rg`; adjust if you changed `project_name`.)
Services start at boot and the gateway keeps its public IP (it's a Standard
static IP, not released when the VM stops).

**Your public IP changed.** Update `operator_cidr` (and `attacker_cidr` if you
use WireGuard) in `terraform.tfvars` and run `make up`.

**Change a rule or setting.** Edit the file under `ansible/roles/...` and run
`make provision` (after `make unlock` if a package must be downloaded).

All shortcuts: `make help`.

## 11. Destroy everything

```bash
make destroy                           # terraform destroy: VMs, public IP, NICs, VNet, NSGs, resource group
```

Verify nothing remains (Azure portal, or
`az resource list --resource-group soc-lab-rg`, or
`az group show --name soc-lab-rg` which should 404 once the resource group
itself is gone), then delete the local secrets and generated files:

```bash
make clean                             # inventory, CA and certificates, passwords, WireGuard config
rm -f terraform/terraform.tfstate*     # only after a successful destroy
```

If you used WireGuard, also run `sudo wg-quick down ./kali-wg0.conf` on the
physical machine.

## 12. Configuration reference

### Terraform ([`terraform/variables.tf`](terraform/variables.tf))

| Variable | Default | Meaning |
|---|---|---|
| `operator_cidr` | required | Only this IP may SSH to the gateway |
| `ssh_public_key_path` | `~/.ssh/soc-lab.pub` | Key installed on all VMs |
| `location` | `westeurope` | Azure region |
| `attacker_image_id`, `attacker_ssh_user` | `null`, `ubuntu` | Attacker image; set both for the Kali Marketplace image |
| `enable_wireguard` | `false` | Also accept a physical attacker over WireGuard |
| `attacker_cidr`, `kali_wg_public_key`, `wg_port`, `wg_tunnel_cidr` | – , –, `51820`, `10.99.0.0/24` | Only used with `enable_wireguard` |
| `vm_sizes` | see [Cost](#cost) | VM size per role (keep `gateway` on a size that supports ≥ 3 NICs) |
| `root_volume_gb` | 40/30/20/30/60/20 | Disk size per role |
| `vnet_cidr`, `edge_`, `attacker_`, `monitored_`, `mgmt_subnet_cidr` | `192.168.0.0/16`, `.1`, `.30`, `.10`, `.20` `.0/24` | Addressing plan |
| `egress_enabled` | `true` | `false` installs a None/blackhole route instead of one via the gateway (`make lockdown`) |

### Ansible ([`ansible/group_vars/all/main.yml`](ansible/group_vars/all/main.yml))

| Variable | Meaning |
|---|---|
| `splunk_deb_url`, `splunk_uf_deb_url` | Required download URLs (put them in `zz-local.yml`) |
| `splunk_indexes` | Index names |
| `wazuh_repo_path`, `wazuh_package_version` | Wazuh repository series and optional version pin |
| `zeek_package`, `zeek_repo_series` | `zeek-lts` or `zeek`; Ubuntu series for the repository |
| `suricata_home_net` | Suricata `HOME_NET` (monitored + management subnets; the attacker subnet is deliberately outside it) |
| `attacker_packages` | Tools installed on the attacker VM |
| `target_weak_user`, `target_weak_password` | The intentionally weak SSH account |
| `*_user` variables | Splunk and Grafana account names |

Passwords live in `ansible/group_vars/all/vault.yml`, generated by
`scripts/gen-secrets.sh` (`--force` regenerates all of them).

### Make targets

`init`, `plan`, `up`, `secrets`, `deps`, `provision`, `lockdown`, `unlock`,
`tunnel`, `attacker`, `check`, `destroy`, `clean`. Override the SSH key path
with `make provision KEY=~/.ssh/other`.

## 13. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `make attacker` hangs or is refused | `operator_cidr` is not your current public IP: fix it and `make up`. Load the key with `ssh-add ~/.ssh/soc-lab`. |
| Attacker cannot reach the target | Check, in order: the attacker route table has `192.168.10.0/24` → the gateway's attacker NIC (VirtualAppliance hop) and the monitored route table has `192.168.30.0/24` → the gateway's monitored NIC (Terraform creates both); `sudo nft list ruleset` on the gateway shows the `iifname` forward rule; the NSGs on both NICs allow the traffic. |
| nmap shows most ports filtered | Expected: only 22, 80 and ICMP get a response from the target. |
| Suricata raises no alerts for scans | Check `HOME_NET` in `/etc/suricata/suricata.yaml` does not contain the attacker subnet. |
| Ansible cannot reach private hosts | Run `ssh-add ~/.ssh/soc-lab` (the jump host uses your agent) and confirm `operator_cidr` is your current IP. |
| Package downloads fail | You ran `make lockdown`. Run `make unlock`, then `make provision`. |
| `az` says you need to accept Marketplace terms | For the real Kali image: `az vm image terms accept --urn <publisher:offer:sku:version>` once per subscription. |
| `MaxNetworkInterfaces` / NIC count error on the gateway | The chosen `vm_sizes.gateway` doesn't support 3 NICs. Check with `az vm list-skus --location <loc> --size <size> --resource-type virtualMachines --query "[].capabilities[?name=='MaxNetworkInterfaces']"` and pick a larger size. |
| Nothing arrives in Splunk | On the gateway or Wazuh host check `splunk list forward-server` and `/opt/splunkforwarder/var/log/splunk/splunkd.log`; TLS name or CA errors appear there. |
| Provisioning stops on Splunk/Zeek/Wazuh/Grafana | Upstream repositories, versions and package names drift. Adjust the variables in `main.yml` and re-run. |
| WireGuard: no handshake | `attacker_cidr` is not the physical machine's current public IP, or UDP 51820 is blocked on your network. |
| On Windows, `ansible`/`terraform` "command not found" | You're in PowerShell/cmd, not WSL. Open the "Ubuntu" app and run everything there - see [section 6](#6-running-the-project-on-windows). |

## 14. Repository layout

```
terraform/          VNet, subnets, routes, NSG/ASG matrix, VMs, generated inventory
ansible/site.yml    playbook: PKI, common, Splunk, gateway/NIDS, Wazuh, target, Grafana, attacker
ansible/roles/      pki, common, gateway (NAT, nftables, optional WireGuard), suricata, zeek,
                    splunk, splunk_uf, wazuh_manager, wazuh_agent, target, grafana, attacker
scripts/            gen-secrets.sh, tunnel.sh, attacker.sh, pre-publish-check.sh
docs/               architecture.eraser, architecture-simple.eraser (diagram sources)
Makefile            shortcuts, see `make help`
```

## 15. Status and known limits

The Azure port in `terraform/` (NSGs, ASGs, route tables, multi-NIC gateway
VM) has **not yet been applied to a live Azure subscription** - it has only
been reviewed for structural correctness, the same way the original AWS
version was before its first real run. Expect small, version-specific fixes
on the first real `make up` (exact VM size NIC limits, the current Ubuntu
marketplace `offer`/`sku` strings, NSG rule-priority collisions if you add
more roles). The Ansible layer is unchanged from the AWS version and was
fully deployed and attacked end-to-end on AWS - it is cloud-agnostic by
design, so it should need no changes, but that assumption deserves a careful
first run too. Please report or fix what you find.

Known limits: single region, no availability zones, single VM per role,
inline NIDS (a production design would mirror traffic), Grafana reads Splunk
through the generic Infinity plugin because the native connector needs a paid
Grafana license, and the target is deliberately vulnerable.

## 16. Contributing and publishing safely

Issues and pull requests are welcome. Before every push run:

```bash
make check
```

It scans for private keys, cloud credentials, e-mail addresses, home-directory
paths, real IP addresses, state files and documents. `.gitignore` already
excludes Terraform state and variables, the generated inventory, certificates
and keys, generated passwords, environment files, and PDF/Office documents.
Never commit anything from `ansible/artifacts/` or `terraform/terraform.tfvars`.

## License

No license has been chosen yet. Add a `LICENSE` file before accepting
contributions. Splunk, Wazuh, Zeek, Suricata, Grafana, Kali and DVWA are
third-party software under their own licenses.
