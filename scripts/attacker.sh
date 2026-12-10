#!/usr/bin/env bash
# Open a shell on the attacker VM through the gateway (SSH jump host).
# Usage: scripts/attacker.sh <path-to-ssh-private-key>
set -euo pipefail

key="${1:?usage: attacker.sh <ssh-private-key>}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cmd="$(terraform -chdir="$root/terraform" output -raw attacker_ssh_command)"
# shellcheck disable=SC2086
exec $cmd -i "$key" -o StrictHostKeyChecking=accept-new
