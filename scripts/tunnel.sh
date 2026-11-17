#!/usr/bin/env bash
# Open SSH port-forwards through the gateway so you can use the Splunk and
# Grafana web UIs from your browser:
#   Splunk  -> https://localhost:8000
#   Grafana -> https://localhost:3000
# Usage: scripts/tunnel.sh <path-to-ssh-private-key>
# Ctrl-C closes the tunnels.
set -euo pipefail

key="${1:?usage: tunnel.sh <ssh-private-key>}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

gw="$(terraform -chdir="$root/terraform" output -raw gateway_public_ip)"
splunk="$(terraform -chdir="$root/terraform" output -json private_ips | jq -r .splunk)"
grafana="$(terraform -chdir="$root/terraform" output -json private_ips | jq -r .grafana)"

echo "Splunk  : https://localhost:8000"
echo "Grafana : https://localhost:3000   (self-signed lab CA: accept the browser warning or import ansible/artifacts/pki/ca.crt)"
exec ssh -N -i "$key" -o StrictHostKeyChecking=accept-new \
  -L "8000:${splunk}:8000" \
  -L "3000:${grafana}:3000" \
  "ubuntu@${gw}"
