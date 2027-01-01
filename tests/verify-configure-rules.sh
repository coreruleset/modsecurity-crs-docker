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

# The phase actions and MODSEC_TAG go through their own substitutions.
# The last value is written the way the README shows it, with escaped quotes.
for action in \
  "deny,status:302,redirect:https://example.com/a?b=1&c=2#d,tag:'\${MODSEC_TAG}'" \
  "deny,status:302,redirect:https:\\/\\/example.com\\/a?b=1\\&c=2\\#d,tag:\\'\\\${MODSEC_TAG}\\'"; do
  cat > "${workdir}/crs.conf" <<'EOF'
SecAction "id:900000,phase:1,setvar:tx.blocking_paranoia_level=1"
SecDefaultAction "phase:1,log,auditlog,pass"
SecDefaultAction "phase:2,log,auditlog,pass"
EOF
  env -i PATH="${PATH}" CONFIG_FILE="${workdir}/crs.conf" MODSEC_TAG='team/waf&dmz' \
    MODSEC_DEFAULT_PHASE1_ACTION="phase:1,${action}" \
    MODSEC_DEFAULT_PHASE2_ACTION="phase:2,${action}" \
    "$@" "${repo_root}/src/opt/modsecurity/configure-rules.sh" > /dev/null
  for phase in 1 2; do
    grep -Fx "SecDefaultAction \"phase:${phase},deny,status:302,redirect:https://example.com/a?b=1&c=2#d,tag:'team/waf&dmz'\"" \
      "${workdir}/crs.conf" > /dev/null
  done
done

# One backslash escapes the `#`, two are an escaped backslash before a plain `#`.
for tag in 'team#dmz=team#dmz' 'team\#dmz=team#dmz' 'team\\#dmz=team\#dmz' 'team\\\#dmz=team\#dmz'; do
  cat > "${workdir}/crs.conf" <<'EOF'
SecAction "id:900000,phase:1,setvar:tx.blocking_paranoia_level=1"
SecDefaultAction "phase:1,pass,tag:'${MODSEC_TAG}'"
EOF
  env -i PATH="${PATH}" CONFIG_FILE="${workdir}/crs.conf" MODSEC_TAG="${tag%%=*}" \
    "$@" "${repo_root}/src/opt/modsecurity/configure-rules.sh" > /dev/null
  grep -Fx "SecDefaultAction \"phase:1,pass,tag:'${tag#*=}'\"" "${workdir}/crs.conf" > /dev/null
done

printf '%s\n' 'configure-rules value tests passed'
