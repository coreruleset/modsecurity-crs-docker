#!/bin/sh
set -eu

repo_root="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
workdir="$(mktemp -d)"
trap 'rm -rf "${workdir}"' EXIT

if [ "$#" -eq 0 ]; then
  set -- sh
fi

for version in v3 v4; do
  case "${version}" in
    v3) paranoia=paranoia_level ;;
    v4) paranoia=blocking_paranoia_level ;;
  esac

  for value in \
    '.exe/  .bak/' \
    '-n .exe/' \
    '.exe/ * # & \n' \
    "$(printf '.exe/\n.bak/')" \
    "$(printf '.exe/#\n!touch %s/injected\n#' "${workdir}")"; do
    cat > "${workdir}/crs.conf" <<EOF
SecAction "id:900000,phase:1,setvar:tx.${paranoia}=1"
SecAction "id:900240,phase:1,setvar:tx.restricted_extensions=.old/"
EOF
    env -i PATH="${PATH}" CONFIG_FILE="${workdir}/crs.conf" RESTRICTED_EXTENSIONS="${value}" \
      "$@" "${repo_root}/src/opt/modsecurity/configure-rules.sh" > /dev/null
    expected="$(printf '%s' "${value}" | tr '\n' ' ')"
    grep -Fx "SecAction \"id:900240,phase:1,setvar:tx.restricted_extensions=${expected}\"" \
      "${workdir}/crs.conf" > /dev/null
    test ! -e "${workdir}/injected"
  done
done

printf '%s\n' 'configure-rules value tests passed'
