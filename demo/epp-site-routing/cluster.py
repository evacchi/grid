#!/usr/bin/env python3
"""Shape the harness's two kind clusters for the demo.

    cluster.py PREFIX gateways GATEWAY_IMAGE   two Grid gateways in pool-a, one with an EPP
    cluster.py PREFIX servers                  one simulated model server per site
    cluster.py PREFIX restart SITE             restart a site's server, emptying its cache

KUBECONFIG must name the demo's own kubeconfig.

      pool-a                                          pool-b
    +--------------------------------------+        +-------------------+
    | grid-epp-gateway  [praxis | site-epp]|--mTLS->| provider-gateway  |
    | grid-own-gateway  [praxis]           |        |   -> vcr-1        |
    | provider-gateway -> vcr-1            |        +-------------------+
    +--------------------------------------+
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
NS = "grid-system"
NETWORK = "grid-llmd-pool-metrics"
SITES = ("pool-a", "pool-b")

# The gateway that asks the EPP, and the one that picks sites itself.
EPP_GATEWAY = "grid-epp-gateway"
OWN_GATEWAY = "grid-own-gateway"

# Grid's sidecar EPP: loopback only, as the gateway requires.
EPP_ADDRESS = "127.0.0.1:9090"
EPP_IMAGE = "grid-site-epp:dev"

# Each site's server: a real KV cache, a prefill cost per uncached token and 4 slots.
SERVER_CONFIG = """\
port: 8000
model: Qwen/Qwen3-0.6B
served-model-name: [Qwen/Qwen3-0.6B]
mode: random
max-num-seqs: 4
max-model-len: 32768
enable-kvcache: true
kv-cache-size: 2048
block-size: 16
prefill-time-per-token: 1ms
inter-token-latency: 10ms
"""


def kubectl(prefix, site, *args, stdin=None):
    """Run kubectl on one site's cluster, exiting on failure."""
    cmd = ["kubectl", "--context", f"kind-{prefix}-{site}", "-n", NS, *args]
    run = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    if run.returncode:
        sys.exit(f"{site}: kubectl {' '.join(args)}: {run.stderr.strip()}")
    return run.stdout


def provider_endpoint(prefix, site):
    """Where pool-a's gateways dial a site: its provider gateway's load balancer."""
    service = json.loads(kubectl(prefix, site, "get", "svc/provider-gateway", "-ojson"))
    ip = service["status"]["loadBalancer"]["ingress"][0]["ip"]
    return {"cluster": f"llmd-{site}-provider", "site": site, "address": f"{ip}:8443", "sni": f"{site}.grid.internal"}


def register(prefix, endpoints):
    """Name both gateways in each GridNetwork, so the operator serves them, and poll signals."""
    hops = [{"cluster": e["cluster"], "transport": {"mode": "mutual_tls", "sni": e["sni"]}} for e in endpoints]
    ours = {EPP_GATEWAY, OWN_GATEWAY}
    for site in SITES:
        network = json.loads(kubectl(prefix, site, "get", f"gridnetwork/{NETWORK}", "-ojson"))
        refs = [r for r in network["spec"]["consumerGateways"] if r["name"] not in ours]
        if site == "pool-a":
            refs += [{"name": g, "namespace": NS, "localSiteName": site, "providerHopEndpoints": hops} for g in sorted(ours)]
        patch = {"spec": {"signalTransport": {"mode": "poll"}, "consumerGateways": refs}}
        kubectl(prefix, site, "patch", f"gridnetwork/{NETWORK}", "--type=merge", "-p", json.dumps(patch))
    for site in SITES:
        kubectl(prefix, site, "rollout", "restart", "deployment/grid-operator")
        kubectl(prefix, site, "rollout", "status", "deployment/grid-operator", "--timeout=180s")


def install(prefix, name, image, endpoints):
    """Install one Grid gateway through the chart, as the harness's full mode does."""
    repository, tag = image.rsplit(":", 1)
    values = [
        f"fullnameOverride={name}", f"image.repository={repository}", f"image.tag={tag}",
        "image.flavor=grid-gateway", "image.pullPolicy=Never", "praxisConfig.source=render",
        "grid.siteName=pool-a", "praxisConfig.render.role=consumer", "praxisConfig.render.auth.mode=none",
        "service.type=ClusterIP", f"praxisConfig.render.gridServing.networkName={NETWORK}",
        f"praxisConfig.render.gridServing.gatewayRefName={name}",
        f"praxisConfig.render.gridServing.configMapName=grid-serving-{NETWORK}-{name}",
        "gridIdentity.tlsSecretName=consumer-gateway-tls", "gridIdentity.caSecretName=consumer-gateway-tls",
    ]
    for e in endpoints:
        key = f"praxisConfig.render.backends.{e['cluster']}"
        values += [f"{key}.endpoint={e['address']}", f"{key}.site={e['site']}",
                   f"{key}.transport.mode=mutual_tls", f"{key}.transport.sni={e['sni']}"]
    cmd = ["helm", "upgrade", "--install", name, os.path.join(REPO, "charts", "praxis-gateway"),
           "--kube-context", f"kind-{prefix}-pool-a", "-n", NS, "--wait", "--timeout", "300s", "--force-conflicts",
           "--set", "praxisConfig.render.gridServing.enabled=true"]
    for value in values:
        cmd += ["--set-string", value]
    run = subprocess.run(cmd, capture_output=True, text=True)
    if run.returncode:
        sys.exit(f"helm {name}: {run.stderr.strip()}")


def add_epp(prefix):
    """Run the EPP beside the EPP gateway and point grid_site_route at it.

    The chart renders no epp block yet, so this edits the rendered config and the Deployment.
    """
    config = f"{EPP_GATEWAY}-config"
    praxis = json.loads(kubectl(prefix, "pool-a", "get", f"cm/{config}", "-ojson"))["data"]["praxis.yaml"]
    lines = [line for line in praxis.split("\n") if not line.strip().startswith("epp: {")]
    at = next(i for i, line in enumerate(lines) if "filter: grid_site_route" in line)
    indent = " " * (lines[at].index("-") + 2)
    lines.insert(at + 1, f'{indent}epp: {{address: "{EPP_ADDRESS}"}}')
    kubectl(prefix, "pool-a", "patch", f"cm/{config}", "--type=merge", "-p",
            json.dumps({"data": {"praxis.yaml": "\n".join(lines)}}))

    with open(os.path.join(HERE, "epp-config.yaml")) as f:
        epp_config = f.read()
    kubectl(prefix, "pool-a", "apply", "-f", "-", stdin=json.dumps({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "site-epp", "namespace": NS},
        "data": {"epp.yaml": epp_config},
    }))
    sidecar = {
        "name": "site-epp", "image": EPP_IMAGE, "imagePullPolicy": "Never",
        "args": ["--config-file=/cfg/epp.yaml", "--enable-classify-api", "--allow-experimental-plugins",
                 "--metrics-port=9090", "--metrics-endpoint-auth=false", "--grpc-port=9002",
                 "--grpc-health-port=9003", "--secure-serving=false", "--tracing=false"],
        # The gateway's own user, so the demo can pause the EPP from the gateway's container.
        "securityContext": {"runAsUser": 100, "runAsGroup": 101, "allowPrivilegeEscalation": False,
                            "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": True},
        "volumeMounts": [{"name": "site-epp", "mountPath": "/cfg"}],
    }
    # A shared process namespace lets the demo pause the EPP without restarting the gateway.
    patch = {"spec": {"template": {"spec": {
        "shareProcessNamespace": True,
        "containers": [sidecar],
        "volumes": [{"name": "site-epp", "configMap": {"name": "site-epp"}}],
    }}}}
    kubectl(prefix, "pool-a", "patch", f"deploy/{EPP_GATEWAY}", "--type=strategic", "-p", json.dumps(patch))
    kubectl(prefix, "pool-a", "rollout", "status", f"deploy/{EPP_GATEWAY}", "--timeout=180s")


def servers(prefix):
    """One server per site, so a site's cache is one server's cache."""
    for site in SITES:
        manifest = kubectl(prefix, site, "create", "cm", "vcr-1-config", "--from-literal=config.yaml=" + SERVER_CONFIG,
                           "--dry-run=client", "-ojson")
        kubectl(prefix, site, "apply", "-f", "-", stdin=manifest)
        kubectl(prefix, site, "scale", "deploy/vcr-2", "--replicas=0")
        restart(prefix, site)


def restart(prefix, site):
    """Restart a site's server: it comes back with an empty cache."""
    kubectl(prefix, site, "rollout", "restart", "deploy/vcr-1")
    kubectl(prefix, site, "rollout", "status", "deploy/vcr-1", "--timeout=180s")


def main():
    prefix, action, *rest = sys.argv[1:]
    if not os.environ.get("KUBECONFIG"):
        sys.exit("set KUBECONFIG to the demo's kubeconfig")
    if action == "gateways":
        endpoints = [provider_endpoint(prefix, site) for site in SITES]
        register(prefix, endpoints)
        for name in (EPP_GATEWAY, OWN_GATEWAY):
            install(prefix, name, rest[0], endpoints)
        add_epp(prefix)
    elif action == "servers":
        servers(prefix)
    elif action == "restart":
        restart(prefix, rest[0])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
