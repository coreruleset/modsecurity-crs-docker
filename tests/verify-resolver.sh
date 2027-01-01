#!/usr/bin/env bash
# Verifies that the nameservers of /etc/resolv.conf end up in the nginx resolver
# directive, whatever white space follows the keyword.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: tests/verify-resolver.sh <image>

  image  nginx image to check, e.g. owasp/modsecurity-crs:nginx
EOF
}

image="${1:-}"
if [ -z "${image}" ]; then
  usage >&2
  exit 2
fi

resolv_conf="$(printf 'nameserver 192.0.2.53\nnameserver\t192.0.2.54\nnameserver  2001:db8::53\n')"
expected='resolver 192.0.2.53 192.0.2.54 [2001:db8::53] valid=5s;'

# Docker manages /etc/resolv.conf, but the container can write to it
config="$(docker run --rm --user root --entrypoint sh -e RESOLV_CONF="${resolv_conf}" "${image}" -c \
  'printf "%s\n" "${RESOLV_CONF}" > /etc/resolv.conf && exec /docker-entrypoint.sh nginx -T' 2>&1)" || {
  printf '%s\n' "${config}" | tail -n 5 >&2
  exit 1
}

if ! grep -qF "${expected}" <<<"${config}"; then
  echo "expected '${expected}', got:" >&2
  grep -F 'resolver ' <<<"${config}" >&2 || true
  exit 1
fi

echo "nameservers of resolv.conf: ok"
