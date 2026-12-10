# SOC Lab on AWS

Build a complete Security Operations Center lab on plain EC2 instances with
**Terraform** and **Ansible**, using only free and open-source tools (no
managed AWS security services), then attack it from an **attacker VM inside the
same VPC** (optionally also from your own physical machine over WireGuard) and
watch the detections appear in Splunk and Grafana.

| Layer | Tool |
|---|---|
| Network IDS | Suricata (signatures) and Zeek (protocol metadata) |
| Host IDS | Wazuh manager and agent |
| SIEM | Splunk Enterprise (evaluation / free license) |
| Dashboards | Grafana OSS (Infinity data source on the Splunk REST API) |
| Attacker | An attacker VM in the VPC (Ubuntu with the Kali tools, or the real Kali image); optionally a physical machine over WireGuard |
| Provisioning | Terraform (infrastructure) and Ansible (configuration) |

## Contents

1. [How it works](#1-how-it-works)
2. [Security model](#2-security-model)
3. [Before you start](#3-before-you-start)
4. [Quick start](#4-quick-start)
5. [Step-by-step guide](#5-step-by-step-guide)
6. [Attack the lab](#6-attack-the-lab)
7. [Optional: attack from a physical machine](#7-optional-attack-from-a-physical-machine-wireguard)
8. [Verify it works](#8-verify-it-works)
9. [Day-to-day operations](#9-day-to-day-operations)
10. [Destroy everything](#10-destroy-everything)
11. [Configuration reference](#11-configuration-reference)
12. [Troubleshooting](#12-troubleshooting)
13. [Repository layout](#13-repository-layout)
14. [Status and known limits](#14-status-and-known-limits)
15. [Contributing and publishing safely](#15-contributing-and-publishing-safely)

> **Authorized use only.** Attack only the instances this repository deploys,
> in your own AWS account. Never aim the attack tools at any other system.
> AWS permits security testing of your own EC2 instances but prohibits
> denial-of-service and flooding: keep any DoS test tiny and brief, or skip it.
> You are responsible for complying with the AWS Acceptable Use Policy and with
> any rules of your school, employer or lab.

---

## 1. How it works

```
                                 AWS VPC 192.168.0.0/16
 ┌──────────────────────────────────────────────────────────────────────────────────────┐
 │  edge subnet 192.168.1.0/24 (public)                                                 │
 │   ┌────────────────────────────────────────────────────────────┐                     │
 │   │ GATEWAY / NIDS (Elastic IP)  =  router + NAT + sensor      │◀── SSH 22 (operator │
 │   │ nftables · Suricata · Zeek · Splunk UF                     │     IP only)        │
 │   └───────▲───────────────────────────┬────────────────────────┘                     │
 │           │ ENI 192.168.30.11         │ ENI 192.168.10.11                            │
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
[`docs/architecture.eraser`](docs/architecture.eraser).

**Why the gateway is inline.** AWS does not allow promiscuous mode or SPAN
ports in a VPC. Instead, the attacker and the target are in different subnets
and the gateway is the only router between them. A route in each subnet's
route table, **more specific than the VPC's built-in local route**, points at
the gateway's network interface, so the attacker cannot reach the target
directly: every attack packet and every reply crosses the sensor, and Suricata
and Zeek see both directions of every conversation. The gateway does **not**
NAT attack traffic, so the logs show the attacker's real address
(`192.168.30.20`).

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
   security group per role. [`terraform/security_groups.tf`](terraform/security_groups.tf)
   lists every allowed flow (source, destination, port) and generates the
   ingress and egress rules from it. Anything not listed is denied.
3. **Role-based users, no shared admin.** Splunk: `splunk_admin` (renamed),
   `soc_analyst` (search and schedule alerts on the SOC indexes only) and
   `svc_grafana` (search only, used by Grafana's data source). Grafana:
   `grafana_admin`, `soc_analyst` (Editor), `soc_viewer` (Viewer); sign-up
   disabled. No default `admin` account exists. All passwords are random and
   stay on your machine.
4. **A contained attacker.** The attacker VM has no public IP and is reachable
   only over SSH from the gateway. Its security group lets it send only the
   attack ports (22, 80, ICMP) toward the monitored subnet, the gateway's
   firewall forwards only attacker-to-monitored traffic, and the management
   subnet (Wazuh, Splunk, Grafana) is unreachable from it. The only
   internet-facing port is SSH 22 on the gateway, limited to your IP.
5. **A host firewall on the gateway.** nftables `input` defaults to drop: only
   loopback, established flows, DHCP, SSH on the edge interface and ping are
   accepted, so the attacker cannot reach the gateway's own services.
6. **Optional WireGuard** (section 7): keyed peer, split tunnel to the monitored
   subnet only, private keys generated on the physical machine and never stored
   in Terraform state or this repository.

Not covered: SSO/MFA, device-posture checks, per-request authorization between
services beyond TLS and security groups, high availability (one AZ, one
instance per role).

## 3. Before you start

### Requirements

| Where | What |
|---|---|
| Workstation (runs Terraform/Ansible) | Terraform ≥ 1.5, Ansible ≥ 2.15 with `ansible-galaxy`, `jq`, `openssl`, `make`, an SSH client, Linux or macOS (use WSL on Windows) |
| AWS account | Credentials able to create VPC, EC2, Elastic IP and key-pair resources, configured through environment variables, `aws configure` or SSO. **Never store credentials in this repository.** |
| Splunk | No account needed to run, but you must copy two download URLs from splunk.com (step 5). Downloading Splunk means you accept its license terms. |
| Physical attacker (optional) | Only for [section 7](#7-optional-attack-from-a-physical-machine-wireguard): Linux with WireGuard tools (`wg`, `wg-quick`) and the attack tools |

### Cost

Everything is free software; you pay only for AWS resources. Defaults:

| Host | Instance | RAM |
|---|---|---|
| gateway / NIDS | t3.medium | 4 GB |
| attacker | t3.small | 2 GB |
| target | t3.small | 2 GB |
| wazuh | t3.medium | 4 GB |
| splunk | t3.large | 8 GB |
| grafana | t3.small | 2 GB |

Roughly **US$0.27–0.32 per hour** while running, plus about US$0.005/h for the
public IPv4 address and a few cents per day for disks. These instances do not
fit the 12-month "free tier" (1 GB micro instances); a new account may have
credits, so check your current plan and the AWS pricing page. Instance types
are variables ([reference](#11-configuration-reference)). Stop or destroy the
lab when you are not using it.

### The attacker image

By default the attacker VM is **Ubuntu 24.04 with the Kali tools installed from
apt** (nmap, hydra, nikto, sqlmap, hping3, wordlists): nothing to subscribe to.
To use the real Kali Linux image, subscribe to it once in the AWS Marketplace
(Terraform cannot do this for you), then set `attacker_ami` and
`attacker_ssh_user = "kali"` in `terraform.tfvars`.

## 4. Quick start

For readers who know the tools. Details follow in [section 5](#5-step-by-step-guide).

```bash
ssh-keygen -t ed25519 -f ~/.ssh/soc-lab -C soc-lab           # workstation

cp terraform/terraform.tfvars.example terraform/terraform.tfvars   # set operator_cidr
make init && make up                                         # build AWS infrastructure
make secrets && make deps                                    # passwords + Ansible collections
$EDITOR ansible/group_vars/all/zz-local.yml                  # Splunk download URLs
eval "$(ssh-agent)" && ssh-add ~/.ssh/soc-lab
make provision                                               # ~20-30 minutes
make lockdown                                                # cut internet egress
make tunnel                                                  # Splunk/Grafana in your browser (new terminal)
make attacker                                                # shell on the attacker VM, then attack (section 6)
make destroy && make clean                                   # tear down
```

## 5. Step-by-step guide

### Step 1. Clone and create the SSH key

```bash
git clone <repository-url> soc-lab-aws
cd soc-lab-aws
ssh-keygen -t ed25519 -f ~/.ssh/soc-lab -C soc-lab
```

Use a dedicated key for the lab. Terraform uploads only the public half.

### Step 2. Configure Terraform

```bash
cp terraform/terraform.tfvars.example terraform/terraform.tfvars
$EDITOR terraform/terraform.tfvars
```

| Variable | Value |
|---|---|
| `operator_cidr` | Your workstation's public IP as `/32` (`curl -s https://checkip.amazonaws.com`). Only this address may SSH to the gateway. |
| `ssh_public_key_path` | `~/.ssh/soc-lab.pub` unless you used another name |
| `region` | Your preferred AWS region |

`0.0.0.0/0` is rejected on purpose. Your public IP changes? Update
`operator_cidr` and run `make up` again.

### Step 3. Build the infrastructure

```bash
make init
make up            # read the plan, then type "yes"
```

This creates the VPC, four subnets, route tables, the security-group matrix,
six instances and an Elastic IP, and writes `ansible/inventory/hosts.yml`
(gitignored: it contains the public IP). Wait about two minutes for the
instances to boot.

### Step 4. Generate secrets and install Ansible collections

```bash
make secrets       # random passwords -> ansible/group_vars/all/vault.yml (gitignored)
make deps          # installs the Ansible collections
```

### Step 5. Configure the hosts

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

It takes roughly 20–30 minutes and is idempotent: if it fails, fix the cause
and run it again.

### Step 6. Isolate the lab

Installing packages required internet access through the gateway. Remove it
before attacking so the whole lab, attacker included, is isolated:

```bash
make lockdown      # deletes the private subnets' default routes and internet egress rules
```

`make unlock` restores it (needed if you run `make provision` again).

### Step 7. Open Splunk and Grafana

```bash
make tunnel        # SSH port-forwards through the gateway; leave it running
```

| UI | URL | Accounts |
|---|---|---|
| Splunk | https://localhost:8000 | `splunk_admin` or `soc_analyst` |
| Grafana | https://localhost:3000 | `grafana_admin`, `soc_analyst` or `soc_viewer` |

Passwords are in `ansible/group_vars/all/vault.yml`. The browser will warn
about the lab's private CA: import `ansible/artifacts/pki/ca.crt` or accept the
warning.

## 6. Attack the lab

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
`ansible/group_vars/all/main.yml` (intentionally guessable). For S4 you may need
to add `victim` to the `sudo` group on the target first.

The target's security group opens only ports 22 and 80 and ICMP to the
attacker, so other ports show as *filtered* in nmap, but the sensor still sees
every probe.

## 7. Optional: attack from a physical machine (WireGuard)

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
5. Run the same scenarios as in section 6. Stop with `sudo wg-quick down ./kali-wg0.conf`.

The tunnel routes `192.168.10.0/24` on that machine: if your own LAN already
uses that range, change the subnet variables in `terraform/variables.tf` first.
A physical attacker attacking from outside AWS is a different setup from the
isolated lab: make sure that is allowed in your context.

## 8. Verify it works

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

## 9. Day-to-day operations

**Pause to save money.** Stopping instances stops compute billing (disks and
the public IP keep billing). Everything is tagged `Project=soc-lab`:

```bash
ids=$(aws ec2 describe-instances --region <region> \
  --filters Name=tag:Project,Values=soc-lab Name=instance-state-name,Values=running \
  --query 'Reservations[].Instances[].InstanceId' --output text)
aws ec2 stop-instances  --region <region> --instance-ids $ids   # later: start-instances
```

Services start at boot and the gateway keeps its Elastic IP.

**Your public IP changed.** Update `operator_cidr` (and `attacker_cidr` if you
use WireGuard) in `terraform.tfvars` and run `make up`.

**Change a rule or setting.** Edit the file under `ansible/roles/...` and run
`make provision` (after `make unlock` if a package must be downloaded).

All shortcuts: `make help`.

## 10. Destroy everything

```bash
make destroy                           # terraform destroy: instances, EIP, ENIs, VPC, security groups, key pair
```

Verify nothing remains (console, or `aws ec2 describe-instances`,
`describe-addresses`, `describe-volumes` filtered on `Project=soc-lab`), then
delete the local secrets and generated files:

```bash
make clean                             # inventory, CA and certificates, passwords, WireGuard config
rm -f terraform/terraform.tfstate*     # only after a successful destroy
```

If you used WireGuard, also run `sudo wg-quick down ./kali-wg0.conf` on the
physical machine.

## 11. Configuration reference

### Terraform ([`terraform/variables.tf`](terraform/variables.tf))

| Variable | Default | Meaning |
|---|---|---|
| `operator_cidr` | required | Only this IP may SSH to the gateway |
| `ssh_public_key_path` | `~/.ssh/soc-lab.pub` | Key installed on all instances |
| `region` | `eu-west-1` | AWS region |
| `attacker_ami`, `attacker_ssh_user` | `null`, `ubuntu` | Attacker image; set both for the Kali Marketplace image |
| `enable_wireguard` | `false` | Also accept a physical attacker over WireGuard |
| `attacker_cidr`, `kali_wg_public_key`, `wg_port`, `wg_tunnel_cidr` | – , –, `51820`, `10.99.0.0/24` | Only used with `enable_wireguard` |
| `instance_types` | see [Cost](#cost) | Instance type per role (keep `gateway` ≥ 3 network interfaces: `t3.medium` or larger) |
| `root_volume_gb` | 40/30/20/30/60/20 | Disk size per role |
| `vpc_cidr`, `edge_`, `attacker_`, `monitored_`, `mgmt_subnet_cidr` | `192.168.0.0/16`, `.1`, `.30`, `.10`, `.20` `.0/24` | Addressing plan |
| `egress_enabled` | `true` | `false` removes internet access for the private hosts (`make lockdown`) |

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

## 12. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `make attacker` hangs or is refused | `operator_cidr` is not your current public IP: fix it and `make up`. Load the key with `ssh-add ~/.ssh/soc-lab`. |
| Attacker cannot reach the target | Check, in order: the attacker subnet route table has `192.168.10.0/24` → the gateway's attacker interface and the monitored route table has `192.168.30.0/24` → the gateway's monitored interface (Terraform creates both); *source/destination check* is off on the gateway interfaces; `sudo nft list ruleset` on the gateway shows the `iifname` forward rule. |
| nmap shows most ports filtered | Expected: only 22, 80 and ICMP are open to the attacker. |
| Suricata raises no alerts for scans | Check `HOME_NET` in `/etc/suricata/suricata.yaml` does not contain the attacker subnet. |
| Ansible cannot reach private hosts | Run `ssh-add ~/.ssh/soc-lab` (the jump host uses your agent) and confirm `operator_cidr` is your current IP. |
| Package downloads fail | You ran `make lockdown`. Run `make unlock`, then `make provision`. |
| `The specified instance type is not eligible for Free Tier` | Accounts on the AWS free plan may only use free-tier-eligible types (check with `aws ec2 describe-instance-types --filters Name=free-tier-eligible,Values=true`). Override `instance_types` in `terraform.tfvars`, for example `c7i-flex.large` (4 GB) for the gateway and Wazuh and `m7i-flex.large` (8 GB) for Splunk; keep the gateway on a type with at least 3 network interfaces. |
| Kali Marketplace image fails to launch | Subscribe to the image in the AWS Marketplace first (`OptInRequired`). |
| Nothing arrives in Splunk | On the gateway or Wazuh host check `splunk list forward-server` and `/opt/splunkforwarder/var/log/splunk/splunkd.log`; TLS name or CA errors appear there. |
| Provisioning stops on Splunk/Zeek/Wazuh/Grafana | Upstream repositories, versions and package names drift. Adjust the variables in `main.yml` and re-run. |
| WireGuard: no handshake | `attacker_cidr` is not the physical machine's current public IP, or UDP 51820 is blocked on your network. |

## 13. Repository layout

```
terraform/          VPC, subnets, routes, security-group matrix, instances, generated inventory
ansible/site.yml    playbook: PKI, common, Splunk, gateway/NIDS, Wazuh, target, Grafana, attacker
ansible/roles/      pki, common, gateway (NAT, nftables, optional WireGuard), suricata, zeek,
                    splunk, splunk_uf, wazuh_manager, wazuh_agent, target, grafana, attacker
scripts/            gen-secrets.sh, tunnel.sh, attacker.sh, pre-publish-check.sh
docs/               architecture.eraser (diagram source)
Makefile            shortcuts, see `make help`
```

## 14. Status and known limits

Terraform passes `terraform validate` and the playbook passes
`ansible-playbook --syntax-check`; the gateway firewall rules were validated
with `nft -c`. The lab has **not** yet been deployed end-to-end on a live AWS
account. Expect small, version-specific fixes on the first real run (package
names, Splunk and Grafana settings, the DVWA curl snippet). Two things worth
checking first: that the attacker and monitored route tables point at the
gateway's network interfaces (the routes more specific than the VPC local
route), and that the management hosts reach the internet through the gateway's
primary interface. Please report or fix what you find.

Known limits: single availability zone, single instance per role, inline NIDS
(a production design would mirror traffic), Grafana reads Splunk through the
generic Infinity plugin because the native connector needs a paid Grafana
license, and the target is deliberately vulnerable.

## 15. Contributing and publishing safely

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
