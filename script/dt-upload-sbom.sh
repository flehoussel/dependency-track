#!/usr/bin/env bash
# Upload an SBOM to Dependency-Track, wait for its processing, then upload it
# again as VEX so that the vulnerabilities the SBOM declares as fixed or not
# affecting (SPDX "CVEs fixed", SPDX 3 VEX relationships, CycloneDX VEX) are applied.
#
# Usage: dt-upload-sbom.sh [options] <sbom>
#
#   -e <file>     .env file holding DT_API_KEY=... and optionally DT_URL=...
#                 (default: .env in the current directory)
#   -u <url>      API server URL (default: DT_URL from the .env file, else http://localhost:8080)
#   -p <name>     project name (default: SBOM file name without its extensions)
#   -v <version>  project version (default: 1)
#   -n            do not upload the SBOM as VEX
#   -t <seconds>  maximum wait per upload (default: 600)
#
# The project is created if it does not exist. The API key needs the
# BOM_UPLOAD and PROJECT_CREATION_UPLOAD permissions, plus
# VULNERABILITY_ANALYSIS_UPDATE for the VEX upload.
#
# Requires bash and curl only.

set -euo pipefail

env_file=.env
url=
project=
version=1
vex=true
timeout=600

usage() { sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit "${1:-2}"; }

while getopts "e:u:p:v:nt:h" opt; do
  case $opt in
    e) env_file=$OPTARG ;;
    u) url=$OPTARG ;;
    p) project=$OPTARG ;;
    v) version=$OPTARG ;;
    n) vex=false ;;
    t) timeout=$OPTARG ;;
    h) usage 0 ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || usage
sbom=$1
[ -r "$sbom" ] || { echo "Cannot read SBOM: $sbom" >&2; exit 1; }
[ -r "$env_file" ] || { echo "Cannot read env file: $env_file" >&2; exit 1; }

# Read the .env file without sourcing it, so that it cannot run commands.
env_value() {
  sed -n "s/^[[:space:]]*\(export[[:space:]]\+\)\{0,1\}$1[[:space:]]*=[[:space:]]*//p" "$env_file" \
    | tail -n 1 | tr -d '\r' | sed 's/^"\(.*\)"$/\1/; s/^'"'"'\(.*\)'"'"'$/\1/'
}
api_key=$(env_value DT_API_KEY)
[ -n "$api_key" ] || { echo "DT_API_KEY not found in $env_file" >&2; exit 1; }
url=${url:-$(env_value DT_URL)}
url=${url:-http://localhost:8080}
api=${url%/}/api/v1

if [ -z "$project" ]; then
  project=$(basename "$sbom")
  project=${project%%.*}
fi

# Run curl, print the body, and fail with the body on an HTTP error.
call() {
  local out code
  out=$(curl -sS -w '\n%{http_code}' -H "X-Api-Key: $api_key" "$@") || return 1
  code=${out##*$'\n'}
  out=${out%$'\n'*}
  if [ "$code" -ge 400 ] || [ "$code" -lt 200 ]; then
    echo "HTTP $code: $out" >&2
    [ "$code" = 403 ] && echo "The API key lacks a permission for this call." >&2
    return 1
  fi
  printf '%s' "$out"
}

json_field() { sed -n "s/.*\"$1\":\"\{0,1\}\([^\",}]*\).*/\1/p" | head -n 1; }

wait_token() {
  local deadline=$((SECONDS + timeout)) processing
  while [ $SECONDS -lt "$deadline" ]; do
    processing=$(call "$api/event/token/$1" | json_field processing)
    [ "$processing" = false ] && return 0
    sleep 2
  done
  echo "Timed out after ${timeout}s waiting for token $1" >&2
  return 1
}

echo "Uploading $sbom to project '$project' version '$version' ($url)"
token=$(call -X POST "$api/bom" \
  --form-string "projectName=$project" \
  --form-string "projectVersion=$version" \
  --form-string autoCreate=true \
  -F "bom=@$sbom") || exit 1
token=$(json_field token <<<"$token")
echo "  BOM accepted, token $token, waiting for processing..."
wait_token "$token"
echo "  BOM processed"

lookup=$(call -G "$api/project/lookup" --data-urlencode "name=$project" --data-urlencode "version=$version")
uuid=$(json_field uuid <<<"$lookup")

if $vex; then
  token=$(call -X POST "$api/vex" --form-string "project=$uuid" -F "vex=@$sbom") || {
    echo "VEX upload failed. It needs the VULNERABILITY_ANALYSIS_UPDATE permission; use -n to skip it." >&2
    exit 1
  }
  token=$(json_field token <<<"$token")
  echo "  VEX accepted, token $token, waiting for processing..."
  wait_token "$token"
  echo "  VEX processed"
fi

components=$(curl -sS -D - -o /dev/null -H "X-Api-Key: $api_key" "$api/component/project/$uuid?pageSize=1" \
  | tr -d '\r' | sed -n 's/^[Xx]-[Tt]otal-[Cc]ount: //p')
echo "Project $uuid: ${components:-?} components"
echo "Vulnerability analysis runs in the background; metrics appear in the UI once it completes."
