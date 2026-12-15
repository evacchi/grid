#!/usr/bin/env bash
# Bring up the demo's two kind clusters and shape them for the demo.
#
#   setup.sh [STATE_DIR]
#
# 1. The repo's llm-d pool-metrics harness creates pool-a and pool-b: Grid operators,
#    provider gateways, simulated model servers.
# 2. cluster.py adds the two Grid gateways to pool-a (one with an EPP beside it) and
#    gives each site one server with a real KV cache.
#
# The images below must exist locally; see README.md. Override any with its variable.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
STATE=${1:-${TMPDIR:-/tmp}/grid-epp-demo}

OPERATOR_IMAGE=${OPERATOR_IMAGE:-grid-operator:dev}
GRID_GATEWAY_IMAGE=${GRID_GATEWAY_IMAGE:-grid-gateway:dev}
OVERLAY_SYNC_IMAGE=${OVERLAY_SYNC_IMAGE:-grid-overlay-sync:dev}
PRAXIS_IMAGE=${PRAXIS_IMAGE:-praxis-ai:dev}
EPP_IMAGE=grid-site-epp:dev # cluster.py refers to this tag

for image in "$OPERATOR_IMAGE" "$GRID_GATEWAY_IMAGE" "$OVERLAY_SYNC_IMAGE" "$PRAXIS_IMAGE" "$EPP_IMAGE"; do
    docker image inspect "$image" >/dev/null 2>&1 || { echo "missing image $image: see README.md" >&2; exit 1; }
done

mkdir -p "$STATE/evidence"
export KUBECONFIG=$STATE/kubeconfig

# The clusters, with the harness's own checks.
echo "creating clusters (logs in $STATE/up.log)"
(
    cd "$REPO"
    GRID_XTASK_OPERATOR_IMAGE=$OPERATOR_IMAGE \
    GRID_XTASK_GRID_GATEWAY_IMAGE=$GRID_GATEWAY_IMAGE \
    GRID_XTASK_OVERLAY_SYNC_IMAGE=$OVERLAY_SYNC_IMAGE \
    GRID_XTASK_GATEWAY_IMAGE=$PRAXIS_IMAGE \
    GRID_XTASK_IMAGE_PULL_POLICY=Never \
    GRID_XTASK_SESSION_AFFINITY_STORE=omit \
        cargo xtask env run-grid-llmd-pool-metrics-demo --quick --evidence-dir "$STATE/evidence"
) >"$STATE/up.log" 2>&1

PREFIX=$(kind get clusters | grep '^grid-llmd-pm-.*-pool-a$' | tail -1 | sed 's/-pool-a$//')
[ -n "$PREFIX" ] || { echo "no demo clusters found; see $STATE/up.log" >&2; exit 1; }
echo "$PREFIX" >"$STATE/prefix"

# Quick mode does not load the Grid gateway image; the EPP image is the demo's own.
for image in "$GRID_GATEWAY_IMAGE" "$EPP_IMAGE"; do
    docker save "$image" -o "$STATE/image.tar"
    kind load image-archive "$STATE/image.tar" --name "$PREFIX-pool-a"
done

python3 "$HERE/cluster.py" "$PREFIX" gateways "$GRID_GATEWAY_IMAGE"
python3 "$HERE/cluster.py" "$PREFIX" servers

echo
echo "ready. run the demo with:"
echo "  cd $HERE && go run . --kubeconfig $KUBECONFIG --prefix $PREFIX"
echo "remove the clusters with:"
echo "  kind get clusters | grep '^$PREFIX-' | xargs -n1 kind delete cluster --name"
