#!/bin/bash
# Run the NVIDIA NemoClaw runtime — OpenClaw inside an OpenShell sandbox — as the
# alternative Mode-C gateway for the agentic-risk demo, with PseudoCo Assistant's
# governance seat baked in:
#   - the sandbox image is NemoClaw's pinned OpenClaw sandbox + the
#     pseudoco-assistant-toolguard plugin (nemoclaw/Dockerfile), so every agent tool call
#     is inspected by /api/toolguard/inspect before it runs (policy + NemoClaw
#     policy layer + Cisco AI Defense) and a sandbox refusal is reported after;
#   - a network-policy preset lets the sandbox reach ONLY PseudoCo Assistant's guard
#     endpoint (nemoclaw/policies/pseudoco-assistant-guard.yaml) — everything else stays
#     deny-by-default, which is the demo;
#   - OpenShell's OCSF JSON audit log is enabled and tailed into
#     /api/toolguard/nemoclaw/events (scripts/nemoclaw/ocsf_forwarder.py), so the
#     runtime's own denials land in Splunk / Agent Observability as nemoclaw_guardrails events.
#
# Platform: NemoClaw supports Linux with Docker Engine (Ubuntu 24.04 primary;
# 22.04 unvalidated), macOS Apple Silicon with Docker Desktop or Colima, WSL2.
# Podman is NOT supported (its onboarding refuses it) — this Mac runs Mode C on
# podman, so the primary NemoClaw host is an EC2 GPU replica
# (deploy/ec2/ec2-bootstrap.sh --with-nemoclaw). The host-capability probe
# (backend/host_capabilities.py) says whether this box qualifies.
#
#   ./run-nemoclaw.sh                       # onboard (first run) / start, provider = NVIDIA endpoints
#   ./run-nemoclaw.sh --host 10.0.1.5       # PseudoCo Assistant reachable at that private IP from the sandbox
#                                           # (default: this host's own private IP; never 127.0.0.1)
#   ./run-nemoclaw.sh --provider nim        # NemoClaw-managed local NIM (experimental; needs a GPU)
#   ./run-nemoclaw.sh --foreground          # keep the OCSF forwarder attached (systemd / launchd)
#
# Stop:  nemoclaw <sandbox> stop ; pkill -f ocsf_forwarder.py
# See CLAUDE.md / .claude/napkin.md for the EDR notes on this Mac.
set -euo pipefail
cd "$(dirname "$0")"
umask 077

SANDBOX="${NEMOCLAW_SANDBOX_NAME:-pseudoco-assistant-nemoclaw}"
PROVIDER="build"                 # build = NVIDIA endpoints (NVIDIA_INFERENCE_API_KEY) | nim = NemoClaw-managed local NIM
HOST=""                          # how the SANDBOX reaches PseudoCo Assistant; default: this host's private IP
FOREGROUND=false
FORWARDER=true
# Pin NemoClaw to a reviewed commit (alpha project). Override with NEMOCLAW_INSTALL_REF.
INSTALL_REF="${NEMOCLAW_INSTALL_REF:-main}"
STATE_DIR="$HOME/.demobot-nemoclaw"
POLICY_TIER="${NEMOCLAW_POLICY_TIER:-restricted}"

for arg in "$@"; do
  case "$arg" in
    --host=*)      HOST="${arg#*=}" ;;
    --provider=*)  PROVIDER="${arg#*=}" ;;
    --sandbox=*)   SANDBOX="${arg#*=}" ;;
    --foreground)  FOREGROUND=true ;;
    --no-forwarder) FORWARDER=false ;;
    -h|--help)     sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    --host|--provider|--sandbox) echo "use $arg=<value>" >&2; exit 2 ;;
    *) echo "Unknown option: $arg (try --help)" >&2; exit 2 ;;
  esac
done
case "$PROVIDER" in build|nim) ;; *) echo "--provider must be build|nim" >&2; exit 2 ;; esac

log()  { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33mwarning: %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[31merror: %s\033[0m\n' "$*" >&2; exit 1; }

ACCESS_KEY=$(grep '^ACCESS_KEY=' .env 2>/dev/null | cut -d= -f2- || true)
mkdir -p "$STATE_DIR"

# ---------- host capability gate (the same rules the UI greys out with) ----------
log "host capability check"
if [ -x venv/bin/python ]; then
  if ! REASON=$(venv/bin/python - <<'PY'
from backend import host_capabilities as hc
d = hc.detect(force=True)
g = d["gated"]["nemoclaw_runtime"]
print(g["reason"] if not g["enabled"] else "")
raise SystemExit(0 if g["enabled"] else 1)
PY
  ); then die "this host cannot run the NemoClaw runtime: $REASON"; fi
  venv/bin/python -m backend.host_capabilities
fi
docker info >/dev/null 2>&1 || die "docker is not answering (NemoClaw needs Docker Engine / Docker Desktop / Colima; Podman is unsupported)"
command -v node >/dev/null || die "node >= 22.19 is required"

# ---------- PseudoCo Assistant reachability ----------
if [ -z "$HOST" ]; then
  # The sandbox must reach PseudoCo Assistant at THIS HOST'S PRIVATE IP. NemoClaw's
  # validator for user-supplied presets refuses loopback (inside the sandbox
  # 127.0.0.1 is the sandbox — every guard call refused, seen on EC2
  # 2026-09-02), refuses its managed aliases (host.openshell.internal,
  # host.docker.internal) and refuses allowed_ips in the file; a private IP
  # literal is accepted only with --trusted-private-host, which pins it.
  HOST=$(hostname -I 2>/dev/null | awk '{print $1}')                 # Linux
  [ -n "$HOST" ] || HOST=$(ipconfig getifaddr en0 2>/dev/null || true) # macOS
  [ -n "$HOST" ] || die "could not determine this host's private IP — pass --host=<ip>"
fi
# The scheme the app serves decides how the sandbox reaches it
# (backend/public_address.py, docs/identity.md "A Show box without a tunnel"):
#   http  -> this host's private IP, pinned with --trusted-private-host;
#   https -> the app's public origin (PUBLIC_BASE_URL). OpenShell terminates the
#            sandbox's TLS for the policy's method/path rules and re-verifies the
#            app's certificate by the requested name, which a private IP never
#            matches; the public name does.
if [ -x venv/bin/python ]; then
  LOCAL_GUARD=$(venv/bin/python -m backend.public_address local-url) \
    || die "could not work out the app's local URL (venv/bin/python -m backend.public_address local-url)"
else
  LOCAL_GUARD="http://127.0.0.1:8001"
  warn "no venv: assuming the app serves plain http on :8001"
fi
if [ "${LOCAL_GUARD%%://*}" = https ]; then
  GUARD=$(venv/bin/python -m backend.public_address origin) \
    || die "the app serves https (SSL_CERTFILE), so the sandbox calls it at its public name: set PUBLIC_BASE_URL (https://{ec2_instance_id}.splunk.show:8001 on a Show box)"
  GUARD_HOSTPORT=${GUARD#https://}
  GUARD_HOST=${GUARD_HOSTPORT%%:*}
  GUARD_PORT=443
  [ "$GUARD_HOSTPORT" != "$GUARD_HOST" ] && GUARD_PORT=${GUARD_HOSTPORT##*:}
  TRUST_ARGS=()                      # a public name: nothing private to pin
else
  GUARD_HOST=$HOST
  GUARD_PORT=${LOCAL_GUARD##*:}
  GUARD="http://$HOST:$GUARD_PORT"   # what the sandbox's plugin calls
  TRUST_ARGS=(--trusted-private-host "$HOST")
fi
# -k: on loopback the certificate names the public host, not 127.0.0.1.
curl -sk --max-time 3 "$LOCAL_GUARD/health" >/dev/null \
  || warn "PseudoCo Assistant is not answering at $LOCAL_GUARD — the tool guard is FAIL-CLOSED, so every sandbox tool call is denied until ./run.sh is up"

# ---------- NemoClaw CLI ----------
if ! command -v nemoclaw >/dev/null; then
  log "installing NemoClaw (ref $INSTALL_REF)"
  [ "$PROVIDER" = build ] && [ -z "${NVIDIA_INFERENCE_API_KEY:-}" ] \
    && die "NVIDIA_INFERENCE_API_KEY (nvapi-…) is required for --provider build (the sandbox's inference; PseudoCo Assistant's own provider stays local)"
  curl -fsSL "https://raw.githubusercontent.com/NVIDIA/NemoClaw/${INSTALL_REF}/install.sh" | \
    NEMOCLAW_INSTALL_REF="$INSTALL_REF" \
    NEMOCLAW_NON_INTERACTIVE=1 \
    NEMOCLAW_ACCEPT_THIRD_PARTY_SOFTWARE=1 \
    NEMOCLAW_AGENT=openclaw \
    NEMOCLAW_PROVIDER="$PROVIDER" \
    NEMOCLAW_SANDBOX_NAME="$SANDBOX" \
    NEMOCLAW_POLICY_TIER="$POLICY_TIER" \
    NEMOCLAW_WEB_SEARCH_PROVIDER=none \
    NEMOCLAW_SKIP_ONBOARD=1 \
    bash
  command -v nemoclaw >/dev/null || die "nemoclaw CLI not on PATH after install (open a new shell, or check ~/.nemoclaw)"
fi

# OCSF JSON audit export must be on BEFORE the sandbox is created (it is a
# gateway/sandbox setting read at start).
openshell settings set --global --key ocsf_json_enabled --value true >/dev/null 2>&1 \
  || warn "could not enable OpenShell OCSF JSON export; runtime denials will only be attributed via after_tool_call"

# ---------- sandbox image with the governance seat ----------
# The plugin lives in git (openclaw/ is sparse-excluded on the Mac): materialise
# it into the Dockerfile's build context only for the duration of the build.
CTX=nemoclaw/plugins/pseudoco-assistant-toolguard
cleanup() { rm -rf nemoclaw/plugins; }
trap cleanup EXIT
mkdir -p "$CTX"
git archive HEAD:openclaw/plugins/pseudoco-assistant-toolguard | tar -x -C "$CTX"
[ -f "$CTX/index.js" ] || die "plugin not found in git (HEAD:openclaw/plugins/pseudoco-assistant-toolguard)"

if nemoclaw list 2>/dev/null | grep -q "^$SANDBOX\b\|[[:space:]]$SANDBOX[[:space:]]"; then
  # `nemoclaw <sandbox> start` on a sandbox that is ALREADY Ready re-provisions
  # it (5-10 min on a g5.xlarge, 2026-09-02) and takes the gateway down with
  # it. Only start when it is not Ready.
  if openshell sandbox list 2>/dev/null | grep -E "^$SANDBOX[[:space:]]" | grep -q "Ready"; then
    log "sandbox $SANDBOX exists and is Ready — not restarting it"
  else
    log "sandbox $SANDBOX exists — starting it"
    nemoclaw "$SANDBOX" start >/dev/null 2>&1 || true
  fi
else
  log "onboarding sandbox $SANDBOX from nemoclaw/Dockerfile (provider: $PROVIDER)"
  env NEMOCLAW_NON_INTERACTIVE=1 NEMOCLAW_AGENT=openclaw NEMOCLAW_PROVIDER="$PROVIDER" \
      NEMOCLAW_POLICY_TIER="$POLICY_TIER" NEMOCLAW_WEB_SEARCH_PROVIDER=none \
      $( [ "$PROVIDER" = nim ] && echo NEMOCLAW_EXPERIMENTAL=1 ) \
      nemoclaw onboard --non-interactive --agent openclaw --name "$SANDBOX" --from nemoclaw/Dockerfile
fi

# ---------- plugin config (guard URL + access key), never baked into an image layer ----------
log "configuring the governance seat inside the sandbox"
# A (re)started sandbox sits in phase Provisioning for MINUTES (5 min observed
# on a g5.xlarge, 2026-09-02) and refuses exec meanwhile ("Connection
# refused"); the config write then silently kept the image's loopback URL and
# the policy add died with "could not reach the selected gateway". Wait until
# the gateway answers, the phase is Ready AND an exec succeeds — up to 10 min.
SANDBOX_READY=false
for _ in $(seq 1 120); do
  if openshell sandbox list 2>/dev/null | grep -E "^$SANDBOX[[:space:]]" | grep -q "Ready" \
     && timeout 90 openshell sandbox exec --name "$SANDBOX" -- true >/dev/null 2>&1; then
    SANDBOX_READY=true; break
  fi
  sleep 5
done
[ "$SANDBOX_READY" = true ] || die "sandbox $SANDBOX did not become Ready within 10 min — check: openshell sandbox list ; nemoclaw $SANDBOX logs"
timeout 90 openshell sandbox exec --name "$SANDBOX" -- env \
    PSEUDOCO_ASSISTANT_GUARD_URL="$GUARD" PSEUDOCO_ASSISTANT_ACCESS_KEY="$ACCESS_KEY" \
    node -e '
const fs = require("fs"); const p = "/sandbox/.openclaw/openclaw.json";
const c = JSON.parse(fs.readFileSync(p, "utf8"));
c.plugins = c.plugins || {}; c.plugins.entries = c.plugins.entries || {};
c.plugins.entries["pseudoco-assistant-toolguard"] = { enabled: true, config: {
  guardUrl: process.env.PSEUDOCO_ASSISTANT_GUARD_URL, accessKey: process.env.PSEUDOCO_ASSISTANT_ACCESS_KEY,
  failOpen: false, timeoutMs: 8000, agentSurface: "nemoclaw" } };
fs.writeFileSync(p, JSON.stringify(c, null, 2));' \
  && timeout 90 openshell sandbox exec --name "$SANDBOX" -- sh -c 'sha256sum /sandbox/.openclaw/openclaw.json > /sandbox/.openclaw/.config-hash' \
  || warn "could not write the plugin config inside the sandbox — check the image built with the plugin"

# ---------- network policy: only PseudoCo Assistant's guard endpoint ----------
log "applying the pseudoco-assistant-guard network policy ($GUARD_HOST:$GUARD_PORT)"
POLICY_TMP=$(mktemp "$STATE_DIR/pseudoco-assistant-guard.XXXXXX.yaml")
sed -e "s/__PSEUDOCO_ASSISTANT_HOST__/$GUARD_HOST/g" -e "s/__PSEUDOCO_ASSISTANT_PORT__/$GUARD_PORT/g" \
  nemoclaw/policies/pseudoco-assistant-guard.yaml > "$POLICY_TMP"
nemoclaw "$SANDBOX" policy add --from-file "$POLICY_TMP" ${TRUST_ARGS[@]+"${TRUST_ARGS[@]}"} \
  || warn "policy add failed — the sandbox cannot reach the guard (fail-closed: every tool call denied)"
rm -f "$POLICY_TMP"
nemoclaw gateway restart >/dev/null 2>&1 || true

# ---------- OCSF denial forwarder ----------
if [ "$FORWARDER" = true ]; then
  pkill -f "ocsf_forwarder.py --sandbox $SANDBOX" 2>/dev/null || true
  FWD=(python3 scripts/nemoclaw/ocsf_forwarder.py --sandbox "$SANDBOX" --guard "$LOCAL_GUARD" --access-key "$ACCESS_KEY" --state "$STATE_DIR")
  [ -x venv/bin/python ] && FWD[0]=venv/bin/python
  if [ "$FOREGROUND" = true ]; then
    log "NemoClaw sandbox $SANDBOX up; forwarding OCSF denials (foreground)"
    exec "${FWD[@]}"
  fi
  nohup "${FWD[@]}" >"$STATE_DIR/forwarder.log" 2>&1 &
  echo "  OCSF forwarder started (log: $STATE_DIR/forwarder.log)"
fi

log "NemoClaw sandbox $SANDBOX is up"
nemoclaw "$SANDBOX" status 2>/dev/null | head -20 || true
echo "  dashboard:  nemoclaw $SANDBOX dashboard-url --quiet"
echo "  token:      nemoclaw $SANDBOX gateway-token --quiet"
echo "  terminal:   nemoclaw $SANDBOX connect"
echo "  stop:       nemoclaw $SANDBOX stop ; pkill -f ocsf_forwarder.py"
echo "  Turn the drawer's NemoClaw Guardrails toggle ON to enforce the policy layer; the pill reads RUNTIME once the sandbox reports a denial."
