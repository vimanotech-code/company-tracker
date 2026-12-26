#!/usr/bin/env bash
# Usage: ./start.sh            this computer: organisations at http://<name>.localhost:8080, owner console at http://localhost:9000
#        ./start.sh --lan      office network over HTTPS. Set TRACKER_DOMAIN to a domain with wildcard DNS for subdomains;
#                              without it organisations open at /b/<name>. The owner console stays on this computer.
set -euo pipefail
cd "$(dirname "$0")"
python3 manage.py init
if [ "${1:-}" = "--lan" ]; then
  domain="${TRACKER_DOMAIN:-}"
  if [ ! -f data/tls/cert.pem ]; then
    python3 manage.py gen-cert --host $(hostname -I) ${domain:+"$domain" "*.$domain"}
  fi
  exec python3 manage.py serve --host 0.0.0.0 --port 8443 --cert data/tls/cert.pem --key data/tls/key.pem --domain "$domain"
fi
exec python3 manage.py serve
