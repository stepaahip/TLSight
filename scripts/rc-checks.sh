#!/usr/bin/env bash
# Security checks of a running stack, before each release candidate (docs/releasing.md).
#
# Builds the images from this checkout, starts them as a separate Compose project with its
# own port, subnets and volumes, and runs:
#   1. container settings  read-only root, cap_drop ALL, no-new-privileges, not privileged,
#                          one published port on 127.0.0.1 only
#   2. isolation           inside each container: what it must not be able to do
#   3. OWASP ZAP baseline  passive web scan; accepted rules in rc-checks/zap-rules.tsv
#   4. Nuclei              known vulnerabilities and misconfigurations (low and above),
#                          without out-of-band tests
# The stack and its volumes are removed at the end. Exit code 0 only when every check passed.
#
# Needs Docker with Compose v2 and internet access for the tool images and Nuclei templates.
# Settings (environment): RC_PORT (default 18443), RC_SUBNETS (default 192.168.220-222).
# The build replaces the local tlsight-*:local images, as docker-compose.dev.yml does.
set -euo pipefail
cd "$(dirname "$0")/.."

ZAP_IMAGE=ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
NUCLEI_IMAGE=docker.io/projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb

port=${RC_PORT:-18443}
net=${RC_SUBNETS:-192.168.22}
url="http://127.0.0.1:${port}"
project=tlsight-rc-checks
work=$(mktemp -d)
failed=()

compose() {
  docker compose -p "$project" --env-file "$work/env" \
    -f docker-compose.yml -f docker-compose.dev.yml "$@"
}

cleanup() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -f "$work/env"
  rmdir "$work"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$1"; }
result() { # name, exit status
  if [ "$2" -eq 0 ]; then echo "-- $1: passed"; else echo "-- $1: FAILED"; failed+=("$1"); fi
}

sed -e "s/^APP_PORT=.*/APP_PORT=${port}/" \
    -e "s#^APP_SUBNET=.*#APP_SUBNET=${net}0.0/24#" \
    -e "s#^FRONTEND_SUBNET=.*#FRONTEND_SUBNET=${net}1.0/24#" \
    -e "s#^EGRESS_SUBNET=.*#EGRESS_SUBNET=${net}2.0/24#" .env.example > "$work/env"

step "Build and start ($project on $url)"
GIT_COMMIT=$(git rev-parse --short HEAD) compose up -d --build --wait --quiet-pull

step "1. Container settings"
status=0
for service in edge web worker; do
  id=$(compose ps -q "$service")
  docker inspect --format \
    '{{.Config.User}} ro={{.HostConfig.ReadonlyRootfs}} privileged={{.HostConfig.Privileged}} caps={{.HostConfig.CapDrop}} sec={{.HostConfig.SecurityOpt}} ports={{range $p, $b := .HostConfig.PortBindings}}{{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{end}}' \
    "$id" > "$work/inspect"
  line=$(cat "$work/inspect")
  rm -f "$work/inspect"
  ok=1
  [[ $line == *"ro=true"* && $line == *"privileged=false"* && $line == *"caps=[ALL]"* \
     && $line == *"no-new-privileges:true"* ]] || ok=0
  if [ "$service" = edge ]; then
    [[ $line == *"ports=127.0.0.1:${port} " ]] || ok=0
  else
    [[ ${line##*ports=} == "" ]] || ok=0  # no published port
  fi
  if [ "$ok" -eq 1 ]; then echo "PASS  $service: $line"; else echo "FAIL  $service: $line"; status=1; fi
done
result "container settings" "$status"

step "2. Isolation inside the containers"
status=0
for service in web worker; do
  compose exec -T "$service" python - "$service" < scripts/rc-checks/probe.py || status=1
done
# edge (HAProxy on Alpine) has no Python: the same basics with the shell
compose exec -T edge sh -s <<'EOF' || status=1
fail=0
check() { if [ "$2" = yes ]; then echo "PASS  edge: $1"; else echo "FAIL  edge: $1"; fail=1; fi; }
check "runs as UID 99" "$([ "$(id -u)" = 99 ] && echo yes)"
check "no capabilities" "$(grep -q '^CapEff:[[:space:]]*0000000000000000$' /proc/self/status && echo yes)"
check "no-new-privileges" "$(grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status && echo yes)"
check "root filesystem is read-only" "$(touch /usr/rc-probe 2>/dev/null || echo yes)"
check "no docker.sock" "$([ ! -e /var/run/docker.sock ] && [ ! -e /run/docker.sock ] && echo yes)"
exit $fail
EOF
result "isolation" "$status"

step "3. OWASP ZAP baseline"
status=0
# Exit code: 0 clean, 1 a FAIL, 2 a WARN that is not accepted in zap-rules.tsv
docker run --rm --network host -v "$PWD/scripts/rc-checks":/zap/wrk:ro "$ZAP_IMAGE" \
  zap-baseline.py -t "$url" -c zap-rules.tsv -s > "$work/zap" 2>&1 || status=$?
grep -E '^(WARN|FAIL|IGNORE)|WARN-NEW: [0-9]' "$work/zap" || true
rm -f "$work/zap"
result "ZAP baseline" "$status"

step "4. Nuclei"
status=0
# The latest templates are downloaded on each run. -ni: no out-of-band tests, which would send
# data about the target to a public Interactsh server. Findings go to stdout, progress to
# stderr. A run that loaded no templates is a failure, not a pass.
docker run --rm --network host "$NUCLEI_IMAGE" -u "$url" -severity low,medium,high,critical \
  -ni -no-color > "$work/nuclei" 2> "$work/nuclei.log" || status=1
grep -E '^\[INF\] (Current nuclei-templates|Templates loaded)' "$work/nuclei.log" || true
if ! grep -q '^\[INF\] Templates loaded for current scan' "$work/nuclei.log"; then
  grep -E '^\[(ERR|FTL)\]' "$work/nuclei.log" || true
  status=1
elif [ -s "$work/nuclei" ]; then
  cat "$work/nuclei"
  status=1
else
  echo "no findings"
fi
rm -f "$work/nuclei" "$work/nuclei.log"
result "Nuclei" "$status"

step "Summary"
if [ "${#failed[@]}" -eq 0 ]; then
  echo "All checks passed ($(git rev-parse --short HEAD))."
else
  echo "FAILED: ${failed[*]}"
  exit 1
fi
