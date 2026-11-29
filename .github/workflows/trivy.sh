#!/usr/bin/env bash

# Every Trivy step of the workflows, so that the pull request check and the
# scheduled scan run the scanner the same way.
#
# Usage:
#   trivy.sh update-db
#       Download or refresh the vulnerability database in TRIVY_CACHE_DIR. This is
#       the only command that runs the scanner with network access.
#   trivy.sh fetch <image> <platform> <tar>
#       Pull one platform of a published image and save it as a tar to scan.
#       Exits with 3 if the registry does not have the image.
#   trivy.sh sarif <image tar> <output.sarif>
#       Report fixed HIGH and CRITICAL vulnerabilities as SARIF, for code scanning.
#   trivy.sh compare <candidate tar> [<baseline tar>]
#       Fail only on fixed HIGH and CRITICAL vulnerabilities the baseline lacks.
#
# Environment:
#   TRIVY_IMAGE      the Trivy image to run (default: the pinned one below)
#   TRIVY_CACHE_DIR  the database directory (default: .trivy-cache)

set -euo pipefail

# renovate: datasource=docker depName=ghcr.io/aquasecurity/trivy
default_image="ghcr.io/aquasecurity/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
TRIVY_IMAGE="${TRIVY_IMAGE:-${default_image}}"
TRIVY_CACHE_DIR="${TRIVY_CACHE_DIR:-${PWD}/.trivy-cache}"

# The scanner runs as the calling user, so everything it writes, the database
# in particular, stays readable to the steps that follow, such as the cache save.
user=(--user "$(id -u):$(id -g)")

# update-db
# mirror.gcr.io is tried first, then ghcr.io. A Docker config written by a login
# step is mounted so the ghcr.io fallback is authenticated, with credentials scoped
# to that registry. Retried, because a rate limit or reset would otherwise fail the
# job.
update_db() {
  local auth=() attempt
  mkdir -p "${TRIVY_CACHE_DIR}"
  if [ -f "${HOME}/.docker/config.json" ]; then
    auth=(-v "${HOME}/.docker/config.json:/docker/config.json:ro" -e DOCKER_CONFIG=/docker)
  fi
  for attempt in 1 2 3; do
    if docker run --rm "${user[@]}" "${auth[@]}" \
      -v "${TRIVY_CACHE_DIR}:/cache" \
      "${TRIVY_IMAGE}" \
      image --cache-dir /cache --download-db-only; then
      return 0
    fi
    echo "::warning::Trivy database download failed (attempt ${attempt} of 3)"
    if [ "${attempt}" -lt 3 ]; then sleep $((attempt * 30)); fi
  done
  return 1
}

# fetch <image> <platform> <tar>
# Docker pulls the platform asked for, so the scanner never talks to a registry and
# never has to pick a manifest itself. Retried, because the pull request check
# would otherwise lose its baseline over a rate limit or reset. A missing image is
# told apart from a failed pull, so a caller can treat only that as "never
# published".
fetch() {
  local attempt err
  for attempt in 1 2 3; do
    if docker pull --platform "${2}" "${1}"; then
      # --platform on save as well: with the containerd image store the tag points
      # at the whole multi-platform index, and only this platform was pulled.
      docker save --platform "${2}" -o "${3}" "${1}"
      return
    fi
    # The inspect fails either way, so its message decides
    err="$(docker manifest inspect "${1}" 2>&1 > /dev/null || true)"
    if printf '%s' "${err}" | grep -Eqi 'manifest unknown|not found'; then
      echo "::warning::${1} is not published"
      return 3
    fi
    echo "::warning::Pulling ${1} failed (attempt ${attempt} of 3)"
    if [ "${attempt}" -lt 3 ]; then sleep $((attempt * 15)); fi
  done
  return 1
}

# scan <image tar> <format> <output file>
# The scanner parses attacker-supplied image contents, so it runs with the network
# switched off and only the database (read-only), the image and an output directory
# mounted. Its layer cache is kept in memory, so nothing it writes ends up in the
# database directory, which is cached and restored by later jobs. Java archives are skipped: scanning them needs a separate 1.5 GB database that is
# not downloaded, and the only ones these images carry come from Debian packages,
# which the OS package scan already covers.
scan() {
  local out_dir
  out_dir="$(dirname "${3}")"
  mkdir -p "${out_dir}"
  docker run --rm --network none "${user[@]}" \
    -v "${TRIVY_CACHE_DIR}:/cache:ro" \
    -v "$(realpath "${1}"):/scan/image.tar:ro" \
    -v "$(realpath "${out_dir}"):/out" \
    "${TRIVY_IMAGE}" \
    image \
    --quiet \
    --cache-dir /cache \
    --cache-backend memory \
    --skip-db-update \
    --input /scan/image.tar \
    --scanners vuln \
    --pkg-types os,library \
    --ignore-unfixed \
    --severity HIGH,CRITICAL \
    --skip-files '**/*.jar' \
    --skip-files '**/*.war' \
    --skip-files '**/*.ear' \
    --skip-files '**/*.par' \
    --format "${2}" \
    --output "/out/$(basename "${3}")"
}

# compare <candidate tar> [<baseline tar>]
#
# Fixed HIGH and CRITICAL vulnerabilities in a distribution often reach Debian or
# Alpine before the upstream httpd and nginx-unprivileged images are rebuilt. In
# that window nothing in this repository can fix them, so failing on them would
# block every pull request. A vulnerability the published image (the baseline)
# lacks, though, is one the pull request introduced, and that is worth failing on.
#
# Both images are scanned with the same database, so only the packages in the
# images can make a difference, not the disclosure date of a vulnerability.
# Without a baseline (the target has never been published), every finding is
# reported but none fails the step.
compare() {
  local candidate="${1}" baseline="${2:-}" out count existing
  out="$(mktemp -d)"
  # shellcheck disable=SC2064 # expand now: out is local to this function
  trap "rm -rf '${out}'" EXIT

  scan "${candidate}" json "${out}/candidate.json"
  findings "${out}/candidate.json" > "${out}/candidate.tsv"

  if [ -z "${baseline}" ]; then
    count="$(wc -l < "${out}/candidate.tsv")"
    if [ "${count}" -gt 0 ]; then
      printf 'No published image to compare with. All findings:\n'
      table "${out}/candidate.tsv"
      printf '::warning::%s fixed HIGH/CRITICAL vulnerabilities; no published image to compare with, so none fails the build\n' "${count}"
    else
      printf 'No fixed HIGH/CRITICAL vulnerabilities.\n'
    fi
    return 0
  fi

  scan "${baseline}" json "${out}/baseline.json"
  findings "${out}/baseline.json" | key | sort -u > "${out}/baseline.keys"

  # New: in the candidate, but not in the baseline (matched on the key columns)
  awk -F'\t' 'FILENAME == ARGV[1] { seen[$0] = 1; next } !(($1 FS $2 FS $3) in seen)' \
    "${out}/baseline.keys" "${out}/candidate.tsv" > "${out}/new.tsv"

  existing="$(($(wc -l < "${out}/candidate.tsv") - $(wc -l < "${out}/new.tsv")))"
  if [ "${existing}" -gt 0 ]; then
    printf 'Already in the published image (not failing the build):\n'
    awk -F'\t' 'FILENAME == ARGV[1] { new[$0] = 1; next } !($0 in new)' \
      "${out}/new.tsv" "${out}/candidate.tsv" | table
    printf '::warning::%s fixed HIGH/CRITICAL vulnerabilities are already in the published image; they need an upstream base image rebuild\n' "${existing}"
  fi

  if [ -s "${out}/new.tsv" ]; then
    printf '\nIntroduced by this change:\n'
    table "${out}/new.tsv"
    printf '::error::%s fixed HIGH/CRITICAL vulnerabilities are not in the published image\n' "$(wc -l < "${out}/new.tsv")"
    return 1
  fi

  printf 'No fixed HIGH/CRITICAL vulnerabilities that the published image does not already have.\n'
}

# findings <JSON report>: one sorted line per vulnerability and package
findings() {
  jq -r '.Results[]?.Vulnerabilities[]?
    | [.VulnerabilityID, .PkgName, (.PkgPath // ""), .Severity, .InstalledVersion, .FixedVersion]
    | @tsv' "${1}" | sort -u
}

# key <findings>: the part that identifies a finding, ignoring package versions
key() {
  cut -f1-3
}

# table [<findings>]: findings as aligned columns under a header
table() {
  { printf 'ID\tPACKAGE\tPATH\tSEVERITY\tINSTALLED\tFIXED\n'; cat "${1:--}"; } | column -t -s $'\t'
}

usage() {
  sed -n '6,16p' "${0}" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

command="${1:-}"
shift || true
case "${command}" in
update-db) [ "$#" -eq 0 ] || usage; update_db ;;
fetch) [ "$#" -eq 3 ] || usage; fetch "$@" ;;
sarif) [ "$#" -eq 2 ] || usage; scan "${1}" sarif "${2}" ;;
compare) case "$#" in 1 | 2) compare "$@" ;; *) usage ;; esac ;;
*) usage ;;
esac
