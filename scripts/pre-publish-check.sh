#!/usr/bin/env bash
# Scan the repository for things that must not reach a public GitHub repo:
# private keys, cloud credentials, e-mail addresses, home-directory paths,
# real-looking public IPs, state files and course documents.
# Run it before every push:  scripts/pre-publish-check.sh
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root" || exit 1
fail=0

# File list = what git would publish (tracked + untracked-but-not-ignored),
# or every file when this is not (yet) a git repository.
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  mapfile -t files < <(git ls-files --cached --others --exclude-standard)
else
  mapfile -t files < <(find . -type f -not -path './.git/*' | sed 's|^\./||')
  echo "note: not a git repo yet, scanning every file (.gitignore is NOT applied)."
fi

check() { # description, grep-ERE
  local hits
  hits=$(grep -nIE -- "$2" "${files[@]}" 2>/dev/null | grep -v 'pre-publish-check.sh' || true)
  if [[ -n "$hits" ]]; then
    echo "FAIL: $1"; echo "$hits" | sed 's/^/    /'; fail=1
  fi
}

check "private key material"        '-----BEGIN ([A-Z ]+)?PRIVATE KEY-----'
check "AWS access key id"           'AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}'
check "AWS secret / token assignment" 'aws_secret_access_key|aws_session_token'
check "e-mail address"              '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
check "home directory path"         '/home/[a-z_][a-z0-9_-]*/|/Users/[A-Za-z0-9_.-]+/|C:\\Users\\'
check "WireGuard private key value" 'PrivateKey *= *[A-Za-z0-9+/]{43}='

# Public IPv4 literals other than RFC1918 / RFC5737 documentation ranges / 0.0.0.0
ip_hits=$(grep -nIEo '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "${files[@]}" 2>/dev/null \
  | grep -vE ':(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|0\.0\.0\.0|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|169\.254\.|255\.|224\.)' \
  | grep -vE ':[0-9]+:[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || true)
ip_hits=$(echo "$ip_hits" | grep -vE '\.(tf|j2|yml|yaml|md|cfg|sh|rules|zeek|xml|conf|example)?:[0-9]+:(1\.[0-9]+\.[0-9]+\.[0-9]+|[0-9]+\.[0-9]+\.0\.0)$' || true)
if [[ -n "${ip_hits// /}" ]]; then
  echo "REVIEW: public-looking IPv4 literals (version numbers can match too)"; echo "$ip_hits" | sed 's/^/    /'
fi

for f in "${files[@]}"; do
  case "$f" in
    *.tfstate|*.tfstate.*|*.tfvars|*.pdf|*.doc|*.docx|*.odt|*.pptx|*.pem|*.key|*.p12|*vault.yml|*hosts.yml)
      [[ "$f" == *.tfvars.example ]] && continue
      echo "FAIL: forbidden file would be published: $f"; fail=1 ;;
  esac
done

if [[ $fail -eq 0 ]]; then echo "OK: no blocking findings."; else echo "Fix the findings above before publishing."; fi
exit $fail
