# SOC Lab on AWS

Build a complete Security Operations Center lab on plain EC2 instances with
**Terraform** and **Ansible**, using only free and open-source tools (no
managed AWS security services), then attack it from your own physical Kali
machine and watch the detections appear in Splunk and Grafana.

| Layer | Tool |
|---|---|
| Network IDS | Suricata (signatures) and Zeek (protocol metadata) |
| Host IDS | Wazuh manager and agent |
| SIEM | Splunk Enterprise (evaluation / free license) |
| Dashboards | Grafana OSS (Infinity data source on the Splunk REST API) |
| Attacker | Your own physical Kali machine, connected over WireGuard |
| Provisioning | Terraform (infrastructure) and Ansible (configuration) |

## Contents

1. [How it works](#1-how-it-works)
2. [Security model](#2-security-model)
3. [Before you start](#3-before-you-start)
4. [Quick start](#4-quick-start)
5. [Step-by-step guide](#5-step-by-step-guide)
6. [Attack the lab](#6-attack-the-lab)
7. [Verify it works](#7-verify-it-works)
8. [Day-to-day operations](#8-day-to-day-operations)
9. [Destroy everything](#9-destroy-everything)
10. [Configuration reference](#10-configuration-reference)
11. [Troubleshooting](#11-troubleshooting)
12. [Repository layout](#12-repository-layout)
13. [Status and known limits](#13-status-and-known-limits)
14. [Contributing and publishing safely](#14-contributing-and-publishing-safely)

> **Authorized use only.** Attack only the instances this repository deploys,
> in your own AWS account. Never aim the attack tools at any other system.
> AWS permits security testing of your own EC2 instances but prohibits
> denial-of-service and flooding: keep any DoS test tiny and brief, or skip it.
> You are responsible for complying with the AWS Acceptable Use Policy and with
> any rules of your school, employer or lab.

---

## 1. How it works

```
 Physical Kali machine                           AWS VPC 192.168.0.0/16
 (your home / lab network)
                                  ┌────────────────────────────────────────────────────────┐
  wg0 10.99.0.2 ═══ WireGuard ═══▶│  edge subnet 192.168.1.0/24 (public)                   │
        UDP 51820, your IP only   │   ┌──────────────────────────────────────────────┐     │
                                  │   │ GATEWAY / NIDS  (Elastic IP)                 │     │
                                  │   │ WireGuard server · nftables NAT/forwarding   │     │
                                  │   │ Suricata · Zeek · Splunk UF                  │     │
                                  │   └───────┬───────────────────────────┬──────────┘     │
                                  │           │ ENI 192.168.10.11         │ ENI 192.168.20.11
                                  │  monitored subnet 192.168.10.0/24     │  mgmt subnet 192.168.20.0/24
                                  │   ┌───────▼──────────┐   ┌────────────▼─────────────────────────┐
                                  │   │ TARGET           │   │ Wazuh manager   .10 (+ Splunk UF)    │
                                  │   │ Apache·DVWA·SSH  │──▶│ Splunk          .30                  │
                                  │   │ Wazuh agent .20  │   │ Grafana         .40                  │
                                  │   └──────────────────┘   └──────────────────────────────────────┘
                                  └────────────────────────────────────────────────────────┘
```

A diagram you can import into [eraser.io](https://www.eraser.io) is in
[`docs/architecture.eraser`](docs/architecture.eraser).

**Why the gateway is inline.** AWS does not allow promiscuous mode or SPAN
ports in a VPC. Instead, the gateway is the router between the attacker tunnel
and the target: every attack packet crosses the sensor, and a VPC route for the
tunnel range (`10.99.0.0/24`) sends the replies back through it, so Suricata
and Zeek see both directions of every conversation.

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
| gateway | 192.168.1.11 / .10.11 / .20.11 | edge, monitored, mgmt | WireGuard, NAT, Suricata, Zeek, Splunk UF |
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
   lists every allowed flow (source, destination, port) once and generates both
   the ingress and the egress rules from it. Anything not listed is denied.
3. **Role-based users, no shared admin.** Splunk: `splunk_admin` (renamed),
   `soc_analyst` (search and schedule alerts on the SOC indexes only) and
   `svc_grafana` (search only, used by Grafana's data source). Grafana:
   `grafana_admin`, `soc_analyst` (Editor), `soc_viewer` (Viewer); sign-up
   disabled. No default `admin` account exists. All passwords are random and
   stay on your machine.
4. **WireGuard for attacker access.** The target has no public IP. The only
   internet-facing ports are UDP 51820 (attacker IP only) and SSH 22 on the
   gateway (your IP only). Peers are keyed, the tunnel is split (it routes the
   monitored subnet only, so the attacker cannot reach Wazuh, Splunk or
   Grafana). The gateway also runs a default-drop host firewall (nftables
   `input` chain): from the tunnel it answers only ping, so the attacker cannot
   reach the gateway's own SSH or other services. Private keys are generated on each endpoint and never enter
   Terraform state or this repository.

Not covered: SSO/MFA, device-posture checks, per-request authorization between
services beyond TLS and security groups, high availability (one AZ, one
instance per role).

## 3. Before you start

### Requirements

| Where | What |
|---|---|
| Workstation (runs Terraform/Ansible) | Terraform ≥ 1.5, Ansible ≥ 2.15 with `ansible-galaxy`, `jq`, `openssl`, `make`, an SSH client, Linux or macOS (use WSL on Windows) |
| AWS account | Credentials able to create VPC, EC2, Elastic IP and key-pair resources, configured through environment variables, `aws configure` or SSO. **Never store credentials in this repository.** |
| Attacker machine | Kali Linux (or any Linux) with WireGuard tools (`wg`, `wg-quick`) and the attack tools |
| Network | Your workstation and attacker must have a stable public IP, or you must be ready to update it (see [Troubleshooting](#11-troubleshooting)) |
| Splunk | No account needed to run, but you must copy two download URLs from splunk.com (step 5). Downloading Splunk means you accept its license terms. |

### Cost

Everything is free software; you pay only for AWS resources. Defaults:

| Host | Instance | RAM |
|---|---|---|
| gateway / NIDS | t3.medium | 4 GB |
| target | t3.small | 2 GB |
| wazuh | t3.medium | 4 GB |
| splunk | t3.large | 8 GB |
| grafana | t3.small | 2 GB |

Roughly **US$0.25–0.30 per hour** while running, plus about US$0.005/h for the
public IPv4 address and a few cents per day for disks. These instances do not
fit the 12-month "free tier" (1 GB micro instances); a new account may have
credits, so check your current plan and the AWS pricing page. Instance types
are variables ([reference](#10-configuration-reference)). Stop or destroy the
lab when you are not using it.

### Network clash warning

The tunnel routes `192.168.10.0/24` from the attacker machine to AWS. If your
home or lab LAN already uses that range, change the subnet variables in
`terraform/variables.tf` (or `terraform.tfvars`) before building.

## 4. Quick start

For readers who know the tools. Details follow in [section 5](#5-step-by-step-guide).

```bash
ssh-keygen -t ed25519 -f ~/.ssh/soc-lab -C soc-lab           # workstation
wg genkey | tee privatekey | wg pubkey > publickey           # attacker machine

cp terraform/terraform.tfvars.example terraform/terraform.tfvars   # edit it
make init && make up                                         # build AWS infrastructure
make secrets && make deps                                    # passwords + Ansible collections
$EDITOR ansible/group_vars/all/zz-local.yml                  # Splunk download URLs
eval "$(ssh-agent)" && ssh-add ~/.ssh/soc-lab
make provision                                               # ~20-30 minutes
# attacker: put your private key in ansible/artifacts/kali-wg0.conf, then
sudo wg-quick up ./kali-wg0.conf
make lockdown                                                # cut internet egress
make tunnel                                                  # Splunk/Grafana in your browser
# ... attack (section 6) ...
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

### Step 2. Create the attacker's WireGuard keys (on the attacker machine)

```bash
umask 077
wg genkey | tee privatekey | wg pubkey > publickey
cat publickey          # 44 characters. Only this PUBLIC key leaves the machine.
```

### Step 3. Configure Terraform

```bash
cp terraform/terraform.tfvars.example terraform/terraform.tfvars
$EDITOR terraform/terraform.tfvars
```

| Variable | Value |
|---|---|
| `operator_cidr` | Your workstation's public IP as `/32` (`curl -s https://checkip.amazonaws.com`) |
| `attacker_cidr` | The attacker machine's public IP as `/32` (omit if identical to the above) |
| `kali_wg_public_key` | Contents of `publickey` |
| `ssh_public_key_path` | `~/.ssh/soc-lab.pub` unless you used another name |
| `region` | Your preferred AWS region |

`0.0.0.0/0` is rejected on purpose.

### Step 4. Build the infrastructure

```bash
make init
make up            # read the plan, then type "yes"
```

This creates the VPC, three subnets, route tables, the security-group matrix,
five instances and an Elastic IP, and writes `ansible/inventory/hosts.yml`
(gitignored: it contains the public IP). Wait about two minutes for the
instances to boot.

### Step 5. Configure the hosts

```bash
make secrets       # random passwords -> ansible/group_vars/all/vault.yml (gitignored)
make deps          # installs the Ansible collections
```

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
and run it again. On success it writes `ansible/artifacts/kali-wg0.conf`.

### Step 6. Connect the attacker machine

Copy `ansible/artifacts/kali-wg0.conf` to the attacker machine and replace
`REPLACE_WITH_YOUR_PRIVATE_KEY` with the contents of the `privatekey` file from
step 2. Then:

```bash
sudo wg-quick up ./kali-wg0.conf
sudo wg show                       # a "latest handshake" appears after the first packet
ping -c2 192.168.10.20             # the target, through the NIDS
```

### Step 7. Isolate the lab

Installing packages required internet access through the gateway. Remove it
before attacking so the lab is isolated:

```bash
make lockdown      # deletes the private hosts' default routes and internet egress rules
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

Passwords are in `ansible/group_vars/all/vault.yml`. The browser will warn
about the lab's private CA: import `ansible/artifacts/pki/ca.crt` or accept the
warning.

### Step 9. Prepare DVWA (one time)

From the attacker machine open `http://192.168.10.20/dvwa/setup.php`, click
**Create / Reset Database**, and log in with DVWA's own defaults (`admin` /
`password`). The target is reachable only through your tunnel.

## 6. Attack the lab

Run these from the attacker machine against `192.168.10.20`. Record the command
and start time of each one so you can measure detection delay.

| # | Scenario | Command | Expected detection |
|---|---|---|---|
| S1 | Reconnaissance (T1046) | `nmap -sS -sV 192.168.10.20` | Suricata scan rule, Zeek `notice.log` / `conn.log` |
| S2 | SSH brute force (T1110) | `hydra -l victim -P /usr/share/wordlists/rockyou.txt -t 4 ssh://192.168.10.20` | Wazuh authentication failures, Zeek `ssh.log` |
| S3 | Web attack (T1190) | `nikto -h http://192.168.10.20/dvwa/` then `sqlmap -u "http://192.168.10.20/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" --cookie="PHPSESSID=<id>; security=low" --batch --dbs` | Suricata web rules, Zeek `http.log`, Wazuh Apache logs |
| S4 | Post-compromise changes (T1136) | `ssh victim@192.168.10.20`, then `sudo useradd testuser` and edit a file under `/etc` | Wazuh file integrity and account-creation alerts |
| S5 | Optional, small (T1498) | `sudo hping3 -S -p 80 -i u20000 -c 500 192.168.10.20` | Suricata, Zeek |

The `victim` account's password is `target_weak_password` in
`ansible/group_vars/all/main.yml` (intentionally guessable). For S4 you may need
to add `victim` to the `sudo` group on the target first.

Stop the tunnel when you finish: `sudo wg-quick down ./kali-wg0.conf`.

## 7. Verify it works

Use this checklist, in order, to find where a failure is.

| Check | Command (where) | Expected |
|---|---|---|
| Tunnel up | `sudo wg show` (attacker) | recent handshake |
| Target reachable | `ping 192.168.10.20` (attacker) | replies |
| Sensor sees traffic | `sudo tcpdump -ni wg0` (gateway) | attacker ↔ target packets |
| Suricata alerts | `sudo tail -f /var/log/suricata/eve.json \| jq 'select(.event_type=="alert")'` (gateway) | alerts during S1/S3 |
| Zeek logs | `ls /opt/zeek/logs/current` (gateway) | `conn.log`, `notice.log`, ... |
| Wazuh agent enrolled | `sudo /var/ossec/bin/agent_control -l` (wazuh host) | target `Active` |
| Forwarders connected | `sudo /opt/splunkforwarder/bin/splunk list forward-server` (gateway, wazuh host) | splunk `Active` |
| Data in Splunk | `index=nids_suricata OR index=nids_zeek OR index=hids_wazuh \| stats count by index` | three indexes with events |
| Grafana data source | Grafana → Connections → Data sources → Splunk → *Save & test* | success |

Useful starting searches: `index=nids_suricata event_type=alert`,
`index=nids_zeek sourcetype=zeek:json notice`, `index=hids_wazuh rule.level>=7`.
Correlation idea: the same `src_ip=10.99.0.2` in a Suricata scan alert and then
in Wazuh SSH failures within ten minutes.

Rules and policies to tune (re-run `make provision` after editing):

* `ansible/roles/suricata/files/local.rules`
* `ansible/roles/wazuh_manager/files/local_rules.xml` (test with `/var/ossec/bin/wazuh-logtest`)
* `ansible/roles/zeek/files/lab.zeek`

## 8. Day-to-day operations

**Pause to save money.** Stopping instances stops compute billing (disks and
the public IP keep billing). Everything is tagged `Project=soc-lab`:

```bash
ids=$(aws ec2 describe-instances --region <region> \
  --filters Name=tag:Project,Values=soc-lab Name=instance-state-name,Values=running \
  --query 'Reservations[].Instances[].InstanceId' --output text)
aws ec2 stop-instances  --region <region> --instance-ids $ids   # later: start-instances
```

Services start at boot and the gateway keeps its Elastic IP.

**Your public IP changed.** Update `operator_cidr` / `attacker_cidr` in
`terraform.tfvars` and run `make up`.

**Change a rule or setting.** Edit the file under `ansible/roles/...` and run
`make provision` (after `make unlock` if a package must be downloaded).

All shortcuts: `make help`.

## 9. Destroy everything

```bash
sudo wg-quick down ./kali-wg0.conf     # on the attacker machine
make destroy                           # terraform destroy: instances, EIP, ENIs, VPC, security groups, key pair
```

Verify nothing remains (console, or `aws ec2 describe-instances`,
`describe-addresses`, `describe-volumes` filtered on `Project=soc-lab`), then
delete the local secrets and generated files:

```bash
make clean                             # inventory, CA and certificates, passwords, Kali config
rm -f terraform/terraform.tfstate*     # only after a successful destroy
```

## 10. Configuration reference

### Terraform ([`terraform/variables.tf`](terraform/variables.tf))

| Variable | Default | Meaning |
|---|---|---|
| `operator_cidr` | required | Only this IP may SSH to the gateway |
| `attacker_cidr` | `operator_cidr` | Only this IP may reach the WireGuard port |
| `kali_wg_public_key` | required | Attacker's WireGuard public key |
| `ssh_public_key_path` | `~/.ssh/soc-lab.pub` | Key installed on all instances |
| `region` | `eu-west-1` | AWS region |
| `instance_types` | see [Cost](#cost) | Instance type per role |
| `root_volume_gb` | 40/20/30/60/20 | Disk size per role |
| `vpc_cidr`, `*_subnet_cidr`, `wg_tunnel_cidr`, `wg_port` | `192.168.0.0/16`, `.1/.10/.20.0/24`, `10.99.0.0/24`, `51820` | Addressing plan |
| `egress_enabled` | `true` | `false` removes internet access for private hosts (`make lockdown`) |

### Ansible ([`ansible/group_vars/all/main.yml`](ansible/group_vars/all/main.yml))

| Variable | Meaning |
|---|---|
| `splunk_deb_url`, `splunk_uf_deb_url` | Required download URLs (put them in `zz-local.yml`) |
| `splunk_indexes` | Index names |
| `wazuh_repo_path`, `wazuh_package_version` | Wazuh repository series and optional version pin |
| `zeek_package`, `zeek_repo_series` | `zeek-lts` or `zeek`; Ubuntu series for the repository |
| `suricata_home_net` | Suricata `HOME_NET` (the attacker tunnel is deliberately outside it) |
| `target_weak_user`, `target_weak_password` | The intentionally weak SSH account |
| `*_user` variables | Splunk and Grafana account names |

Passwords live in `ansible/group_vars/all/vault.yml`, generated by
`scripts/gen-secrets.sh` (`--force` regenerates all of them).

### Make targets

`init`, `plan`, `up`, `secrets`, `deps`, `provision`, `lockdown`, `unlock`,
`tunnel`, `check`, `destroy`, `clean`. Override the SSH key path with
`make provision KEY=~/.ssh/other`.

## 11. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| No WireGuard handshake | `attacker_cidr` is not the attacker's current public IP, or UDP 51820 is blocked on your network. Fix the variable, `make up`; compare `sudo wg show` on both ends. |
| Ping works but the target never answers | The VPC route for `10.99.0.0/24` must point at the gateway's monitored interface (Terraform creates it), and source/destination check must be off on the gateway interfaces. |
| Ansible cannot reach private hosts | Run `ssh-add ~/.ssh/soc-lab` (the jump host uses your agent) and confirm `operator_cidr` is your current IP. |
| Package downloads fail | You ran `make lockdown`. Run `make unlock`, then `make provision`. |
| Nothing arrives in Splunk | On the gateway or Wazuh host check `splunk list forward-server` and `/opt/splunkforwarder/var/log/splunk/splunkd.log`; TLS name or CA errors appear there. |
| Provisioning stops on Splunk/Zeek/Wazuh/Grafana | Upstream repositories, versions and package names drift. Adjust the variables in `main.yml` and re-run. |
| `make provision` complains about missing variables | Run `make secrets`, set both Splunk URLs, and re-run `make up` so the inventory contains the WireGuard key. |

## 12. Repository layout

```
terraform/          VPC, subnets, routes, security-group matrix, instances, generated inventory
ansible/site.yml    playbook: PKI, common, Splunk, gateway/NIDS, Wazuh, target, Grafana
ansible/roles/      pki, common, gateway, suricata, zeek, splunk, splunk_uf,
                    wazuh_manager, wazuh_agent, target, grafana
scripts/            gen-secrets.sh, tunnel.sh, pre-publish-check.sh
docs/               architecture.eraser (diagram source)
Makefile            shortcuts, see `make help`
```

## 13. Status and known limits

Terraform files were syntax-checked and the playbook passes
`ansible-playbook --syntax-check`; the lab has not yet been deployed
end-to-end on a live AWS account. Expect small, version-specific fixes on the
first real run (package names, Splunk and Grafana settings). Please report or
fix them.

Known limits: single availability zone, single instance per role, inline NIDS
(a production design would mirror traffic), Grafana reads Splunk through the
generic Infinity plugin because the native connector needs a paid Grafana
license, and the target is deliberately vulnerable.

## 14. Contributing and publishing safely

Issues and pull requests are welcome. Before every push run:

```bash
make check
```

It scans for private keys, cloud credentials, e-mail addresses, home-directory
paths, real IP addresses, state files and documents. `.gitignore` already
excludes Terraform state and variables, the generated inventory, certificates
and keys, generated passwords, environment files, and PDF/Office documents.
Never commit anything from `ansible/artifacts/` or `terraform/terraform.tfvars`.

Use a public-safe git identity (for example a GitHub `noreply` address) so your
real e-mail does not appear in commit history.

## License

No license has been chosen yet. Add a `LICENSE` file before accepting
contributions. Splunk, Wazuh, Zeek, Suricata, Grafana, Kali and DVWA are
third-party software under their own licenses.
