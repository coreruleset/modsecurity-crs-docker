#!/usr/bin/env bash

# Scans the image a pull request built and fails only on vulnerabilities that the
# published image for the same target does not already have.
#
# Fixed HIGH and CRITICAL vulnerabilities in a distribution often reach Debian or
# Alpine before the upstream httpd and nginx-unprivileged images are rebuilt. In
# that window nothing in this repository can fix them, so failing on them would
# block every pull request. A vulnerability the published image lacks, though, is
# one the pull request introduced, and that is worth failing on.
#
# Both images are scanned with the same database, so only the packages in the
# images can make a difference, not the disclosure date of a vulnerability.
#
# Usage: scan-for-new-vulnerabilities.sh <candidate.tar> [<baseline.tar>]
#   Without a baseline (the target has never been published), every finding is
#   reported but none fails the step.
#
# Environment:
#   TRIVY_IMAGE      the Trivy image to run
#   TRIVY_CACHE_DIR  a directory holding an up-to-date Trivy database

set -euo pipefail

candidate="${1:?candidate image tar required}"
baseline="${2:-}"
: "${TRIVY_IMAGE:?}"
: "${TRIVY_CACHE_DIR:?}"

out="$(mktemp -d)"
trap 'rm -rf "${out}"' EXIT

# scan <image tar> <report name>
# The scanner parses attacker-supplied image contents, so it runs with the network
# switched off and only the database, the image and an output directory mounted.
# Java archives are skipped: scanning them needs a separate 1.5 GB database, and
# the only ones these images carry come from Debian packages, which the OS package
# scan already covers.
scan() {
  docker run --rm --network none \
    -v "${TRIVY_CACHE_DIR}:/cache" \
    -v "$(realpath "${1}"):/scan/image.tar:ro" \
    -v "${out}:/out" \
    "${TRIVY_IMAGE}" \
    image \
    --quiet \
    --cache-dir /cache \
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
    --format json \
    --output "/out/${2}.json"
}

# findings <report name>: one sorted line per vulnerability and package
findings() {
  jq -r '.Results[]?.Vulnerabilities[]?
    | [.VulnerabilityID, .PkgName, (.PkgPath // ""), .Severity, .InstalledVersion, .FixedVersion]
    | @tsv' "${out}/${1}.json" | sort -u
}

# key <findings>: the part that identifies a finding, ignoring package versions
key() {
  cut -f1-3
}

# table <findings>: findings as aligned columns under a header
table() {
  { printf 'ID\tPACKAGE\tPATH\tSEVERITY\tINSTALLED\tFIXED\n'; cat "${1:--}"; } | column -t -s $'\t'
}

scan "${candidate}" candidate
findings candidate > "${out}/candidate.tsv"

if [ -z "${baseline}" ]; then
  count="$(wc -l < "${out}/candidate.tsv")"
  if [ "${count}" -gt 0 ]; then
    printf 'No published image to compare with. All findings:\n'
    table "${out}/candidate.tsv"
    printf '::warning::%s fixed HIGH/CRITICAL vulnerabilities; no published image to compare with, so none fails the build\n' "${count}"
  else
    printf 'No fixed HIGH/CRITICAL vulnerabilities.\n'
  fi
  exit 0
fi

scan "${baseline}" baseline
findings baseline | key | sort -u > "${out}/baseline.keys"

# New: in the candidate, but not in the baseline (matched on the key columns)
awk -F'\t' 'FILENAME == ARGV[1] { seen[$0] = 1; next } !(($1 FS $2 FS $3) in seen)' \
  "${out}/baseline.keys" "${out}/candidate.tsv" > "${out}/new.tsv"

existing="$(( $(wc -l < "${out}/candidate.tsv") - $(wc -l < "${out}/new.tsv") ))"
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
  exit 1
fi

printf 'No fixed HIGH/CRITICAL vulnerabilities that the published image does not already have.\n'
