#!/usr/bin/env python3
"""Host driver for the local ext-events#35 CloudEvents webhook demo (stdlib only).

    python3 -B demo.py demo     # create/verify the owned k3d cluster, install Knative, run all paths
    python3 -B demo.py prepare  # deploy fresh workloads for the next presentation
    python3 -B demo.py present  # interactive evidence from the same live checks
    python3 -B demo.py down     # ownership-checked teardown of exactly this workspace's cluster
    python3 -B demo.py status   # show ownership/kubeconfig verification only

All state lives in ./.work (0700). HOME, DOCKER_CONFIG, KUBECONFIG, XDG_* and TMPDIR of every
subprocess point inside it. Secrets are generated in memory, sent to Kubernetes over stdin and
never printed, logged or passed as command-line arguments.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import time
from contextlib import redirect_stdout
from pathlib import Path

from walkthrough import Walkthrough

ROOT = Path(__file__).resolve().parent
WORK = ROOT / ".work"
STATE = WORK / "state.json"
KCFG = WORK / "kubeconfig"
NS = "mcp-ce-demo"
K3S_IMAGE = "rancher/k3s:v1.35.5-k3s1"
OWNER_LABEL = "mcp-ce-demo.owner"
KN_BASE = "https://github.com/knative/eventing/releases/download/knative-v1.24.1/"
KN_MANIFESTS = [
    ("eventing-crds.yaml", "791cc302466ab4b42cbf84a91508e968e6633cc0cb258afc6384adf8ab1a71e9"),
    ("eventing-core.yaml", "58271d9ed52b5aa90b7e5872edab6927775b27a43ac2ced9ffc150035843b256"),
    ("in-memory-channel.yaml", "f22feee9eb89b817bcd5af79c1887c867f2710fbc2c685566d126e85d4bb91a4"),
    ("mt-channel-broker.yaml", "64643b211809bd5993f84174478136be6fb7fdddf5a95971f260f0e1639295d3"),
]
KN_DEPLOYS = {
    "eventing-core.yaml": ["eventing-controller", "eventing-webhook"],
    "in-memory-channel.yaml": ["imc-controller", "imc-dispatcher"],
    "mt-channel-broker.yaml": ["mt-broker-controller", "mt-broker-filter", "mt-broker-ingress"],
}
APPS = ["mcp-server", "beta-adapter", "ce-gateway", "monitor", "client-sink", "test-client"]
SVC = lambda name: f"{name}.{NS}.svc.cluster.local"  # noqa: E731
GW_URL = f"https://{SVC('ce-gateway')}/"
ADAPTER_URL = f"https://{SVC('beta-adapter')}/hooks/demo-client"
PARSE_FAIL_MSG = '"msg":"failed to extract event from request"'
PARSE_FAIL_ERR = "unknown Message encoding"
EXPECTED_PROBES = 12          # 4 Beta shapes + 2 ordinary CE + 5 bad-auth + 1 OPTIONS
STATE_FIELDS = {"cluster": r"mcpce-[0-9a-f]{8}", "owner": r"[0-9a-f]{32}", "docker_host": r"unix:///\S+",
                "phase": r"creating|created"}

RESULTS = []


def say(msg):
    print(f"==> {msg}", flush=True)


def die(msg):
    print(f"ERROR: {msg}", file=sys.stderr, flush=True)
    sys.exit(1)


def check(name, cond, detail=""):
    RESULTS.append(bool(cond))
    print(f"  {'PASS' if cond else 'FAIL'} [driver] {name}" + (f" -- {detail}" if detail else ""), flush=True)
    return cond


# ------------------------------------------------------------------------------ sandbox

def write_private(path, data, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.chmod(path, mode)


def ensure_work():
    os.umask(0o077)
    if WORK.is_symlink():
        die(f"{WORK} must not be a symlink")
    for d in ["", "home", "docker-config", "tmp", "xdg/config", "xdg/cache", "xdg/data", "xdg/state", "manifests", "run"]:
        p = WORK / d
        p.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(p, 0o700)


def discover_docker_host():
    """Read-only lookup of the local daemon socket (the one allowed use of the real environment)."""
    dh = os.environ.get("DOCKER_HOST", "")
    if not dh:
        try:
            dh = subprocess.run(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
                                capture_output=True, text=True, timeout=20, check=True).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            die("could not read the current docker context endpoint")
    if not dh.startswith("unix://"):
        die("only a local unix:// Docker endpoint is allowed (got a non-unix endpoint)")
    sock = dh[len("unix://"):]
    try:
        if not stat.S_ISSOCK(os.stat(sock).st_mode):
            die(f"{sock} is not a socket")
    except OSError:
        die(f"docker socket {sock} not found")
    return dh


def sandbox_env(docker_host):
    w = str(WORK)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
        "HOME": f"{w}/home", "DOCKER_CONFIG": f"{w}/docker-config", "DOCKER_HOST": docker_host,
        "KUBECONFIG": str(KCFG), "XDG_CONFIG_HOME": f"{w}/xdg/config", "XDG_CACHE_HOME": f"{w}/xdg/cache",
        "XDG_DATA_HOME": f"{w}/xdg/data", "XDG_STATE_HOME": f"{w}/xdg/state",
        "TMPDIR": f"{w}/tmp", "TMP": f"{w}/tmp", "TEMP": f"{w}/tmp", "LC_ALL": "C", "LANG": "C",
        "OPENSSL_CONF": f"{w}/run/openssl.cnf", "PYTHONDONTWRITEBYTECODE": "1", "NO_COLOR": "1",
    }


class Runner:
    def __init__(self, docker_host):
        self.env = sandbox_env(docker_host)
        self.cluster = None

    def run(self, cmd, input=None, check=True, timeout=600, secret_io=False):
        try:
            p = subprocess.run(cmd, input=input, capture_output=True, env=self.env, cwd=ROOT, timeout=timeout,
                               text=not isinstance(input, bytes))
        except subprocess.TimeoutExpired:
            die(f"timeout after {timeout}s: {' '.join(cmd[:4])} ...")
        if check and p.returncode != 0:
            if secret_io:
                die(f"{' '.join(cmd[:3])} failed (output suppressed: may reference secret material)")
            err = (p.stderr or "")[-2000:] if isinstance(p.stderr, str) else ""
            die(f"command failed ({p.returncode}): {' '.join(cmd[:6])}\n{err}")
        return p

    def docker(self, *args, **kw):
        return self.run(["docker", *args], **kw)

    def k3d(self, *args, **kw):
        return self.run(["k3d", *args], **kw)

    def kubectl(self, *args, **kw):
        if not self.cluster:
            die("internal: kubectl used before cluster verification")
        return self.run(["kubectl", "--kubeconfig", str(KCFG), "--context", f"k3d-{self.cluster}", *args], **kw)


# ------------------------------------------------------------------------------ ownership

def valid_state(st):
    port = st.get("api_port") if isinstance(st, dict) else None
    return (isinstance(st, dict) and all(isinstance(st.get(k), str) and re.fullmatch(rx, st[k])
                                         for k, rx in STATE_FIELDS.items())
            and isinstance(port, int) and not isinstance(port, bool) and 1024 <= port <= 65535)


def load_state():
    """None only when no state file exists. Anything unreadable or malformed stops the command
    before any Docker/cluster/file deletion happens."""
    if not STATE.exists() and not STATE.is_symlink():
        return None
    if STATE.is_symlink() or not STATE.is_file():
        die(f"{STATE.relative_to(ROOT)} is not a regular file; refusing (nothing deleted)")
    try:
        st = json.loads(STATE.read_text())
    except (OSError, ValueError):
        st = None
    if not valid_state(st):
        die(f"{STATE.relative_to(ROOT)} is empty or malformed; refusing (nothing deleted). Inspect it manually.")
    return st


def save_state(st):
    write_private(STATE, json.dumps(st, indent=2))


def cluster_resources(r, name):
    """Everything that carries this cluster's k3d label OR whose name contains k3d-<name>-
    (so an unlabelled object squatting on an expected name is seen, not ignored)."""
    fmt = ("{{.ID}}\t{{.Names}}\t{{.Label \"k3d.role\"}}\t{{.Label \"" + OWNER_LABEL + "\"}}\t{{.Label \"app\"}}"
           "\t{{.State}}\t{{.Label \"k3d.cluster\"}}")
    keys = ["id", "name", "role", "owner", "app", "state", "cluster"]
    containers = {}
    for flt in (f"label=k3d.cluster={name}", f"name=k3d-{name}-"):
        for l in r.docker("ps", "-a", "--filter", flt, "--format", fmt).stdout.splitlines():
            if l:
                c = dict(zip(keys, l.split("\t")))
                containers[c["id"]] = c
    containers = list(containers.values())
    vfmt = "{{.Name}}\t{{.Label \"k3d.cluster\"}}"
    vols = {}
    for flt in (f"label=k3d.cluster={name}", f"name=k3d-{name}-"):
        for l in r.docker("volume", "ls", "--filter", flt, "--format", vfmt).stdout.splitlines():
            if l:
                vname, _, vcluster = l.partition("\t")
                vols[vname] = vcluster
    vols = [{"name": k, "cluster": v} for k, v in sorted(vols.items())]
    nets = [n for n in r.docker("network", "ls", "--filter", f"name=k3d-{name}", "--format", "{{.Name}}").stdout.split()
            if n == f"k3d-{name}"]
    return containers, vols, nets


def verify_ownership(r, st, require_running):
    """Every Docker object carrying this cluster's name must be one we expect; the k3s server
    container must carry our persisted owner label and publish only 127.0.0.1:<api_port>."""
    name, owner = st["cluster"], st["owner"]
    containers, vols, nets = cluster_resources(r, name)
    problems = []
    server = None
    for c in containers:
        if c["cluster"] != name:
            problems.append(f"container {c['name']} matches the cluster name but lacks its k3d label")
        elif c["name"] == f"k3d-{name}-server-0" and c["role"] == "server" and c["owner"] == owner:
            server = c
        elif c["name"] == f"k3d-{name}-tools" and c["app"] == "k3d" and c["owner"] in ("", owner):
            pass  # k3d's own helper container; k3d does not propagate runtime labels to it
        else:
            problems.append(f"unexpected container {c['name']} (owner label mismatch or unknown role)")
    for v in vols:
        if v["name"] != f"k3d-{name}-images" or v["cluster"] != name:
            problems.append(f"unexpected or unlabelled volume {v['name']}")
    if server:
        pb = json.loads(r.docker("inspect", "--format", "{{json .HostConfig.PortBindings}}", server["id"]).stdout or "{}")
        want = {"6443/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(st["api_port"])}]}
        if pb != want:
            problems.append(f"server port bindings differ from 127.0.0.1:{st['api_port']} only: {pb}")
    if require_running and (not server or server["state"] != "running"):
        problems.append("owned k3s server container is missing or not running")
    if not server and (containers or vols):
        problems.append("objects exist but no server container carries this workspace's owner label")
    if problems:
        die("ownership verification failed; refusing to touch anything:\n  - " + "\n  - ".join(problems))
    return containers, vols, nets


def refresh_kubeconfig(r, st):
    kc = r.k3d("kubeconfig", "get", st["cluster"], secret_io=True).stdout
    servers = re.findall(r"^\s*server:\s*(\S+)\s*$", kc, re.M)
    if servers != [f"https://127.0.0.1:{st['api_port']}"] or f"current-context: k3d-{st['cluster']}" not in kc:
        die("regenerated kubeconfig does not point at the owned loopback API endpoint")
    write_private(KCFG, kc)
    r.cluster = st["cluster"]
    nodes = r.kubectl("get", "nodes", "-o", "jsonpath={.items[*].metadata.name}").stdout.split()
    if nodes != [f"k3d-{st['cluster']}-server-0"]:
        die(f"API server node list {nodes} does not match the owned cluster")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ensure_cluster(r, docker_host):
    st = load_state()
    if st:
        if st.get("docker_host") != docker_host:
            die("Docker endpoint differs from the one recorded at creation; refusing")
        if st.get("phase") != "created":
            die("a previous cluster creation did not complete; run `make down` (ownership-checked) first")
        verify_ownership(r, st, require_running=True)
        say(f"reusing owned cluster {st['cluster']} (owner label verified, API 127.0.0.1:{st['api_port']})")
    else:
        st = {"cluster": "mcpce-" + secrets.token_hex(4), "owner": secrets.token_hex(16),
              "api_port": free_port(), "docker_host": docker_host, "phase": "creating"}
        if any(cluster_resources(r, st["cluster"])):
            die("generated cluster name already in use (no reuse of pre-existing resources)")
        save_state(st)
        say(f"creating k3d cluster {st['cluster']} (API on 127.0.0.1:{st['api_port']} only; first run pulls images, "
            "this can take several minutes)")
        args = ["cluster", "create", st["cluster"], "--image", K3S_IMAGE, "--servers", "1", "--agents", "0",
                "--api-port", f"127.0.0.1:{st['api_port']}", "--no-lb",
                "--k3s-arg=--disable=traefik@server:0", "--k3s-arg=--disable=servicelb@server:0",
                "--runtime-label", f"{OWNER_LABEL}={st['owner']}@server:0",
                "--kubeconfig-update-default=false", "--kubeconfig-switch-context=false",
                "--wait", "--timeout", "300s"]
        p = r.k3d(*args, check=False, timeout=420)
        if p.returncode != 0:
            die("k3d cluster create failed; run `make down` to remove any owned leftovers.\n" + p.stderr[-1500:])
        verify_ownership(r, st, require_running=True)
        st["phase"] = "created"
        save_state(st)
    refresh_kubeconfig(r, st)
    return st


# ------------------------------------------------------------------------------ Knative

def manifest(r, fname, sha):
    path = WORK / "manifests" / fname
    if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == sha:
        return path
    p = subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", KN_BASE + fname], capture_output=True,
                       env=r.env, timeout=120)
    if p.returncode != 0:
        die(f"download failed for {fname}")
    data = p.stdout
    if hashlib.sha256(data).hexdigest() != sha:
        die(f"sha256 mismatch for {fname}")
    write_private(path, data)
    return path


def apply_retry(r, args, input=None, attempts=24, secret_io=False):
    for i in range(attempts):
        p = r.kubectl("apply", *args, input=input, check=False)
        if p.returncode == 0:
            return p
        err = "" if secret_io else str(p.stderr)
        transient = re.search(r"webhook|connection refused|no endpoints|no matches for kind|i/o timeout|"
                              r"could not find the requested resource|context deadline", err, re.I)
        if not transient and not secret_io:
            die("kubectl apply failed:\n" + err[-2000:])
        time.sleep(5)
    die("kubectl apply kept failing (admission webhook not ready?)" + ("" if secret_io else "\n" + str(p.stderr)[-1500:]))


def knative_ready(r):
    out = r.kubectl("get", "deploy", "-n", "knative-eventing", "-o",
                    "jsonpath={range .items[*]}{.metadata.name}={.status.availableReplicas}{\"\\n\"}{end}",
                    check=False).stdout
    avail = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    return all((avail.get(d) or "0") not in ("", "0") for ds in KN_DEPLOYS.values() for d in ds)


def ensure_knative(r):
    paths = {f: manifest(r, f, s) for f, s in KN_MANIFESTS}
    say("Knative Eventing v1.24.1 manifests verified by sha256")
    if knative_ready(r):
        say("Knative Eventing already installed and available")
        return
    for fname, _ in KN_MANIFESTS:
        say(f"applying {fname}")
        apply_retry(r, ["-f", str(paths[fname])])
        if fname in ("eventing-crds.yaml", "in-memory-channel.yaml"):
            r.kubectl("wait", "--for=condition=Established", "crd", "-l", "knative.dev/crd-install=true", "--timeout=180s")
        for d in KN_DEPLOYS.get(fname, []):
            r.kubectl("rollout", "status", f"deploy/{d}", "-n", "knative-eventing", "--timeout=600s")


# ------------------------------------------------------------------------------ demo deploy

def pki(r, run_dir, run_id):
    ossl = os.environ.get("OPENSSL", "openssl")
    names = ["mcp-server", "beta-adapter", "ce-gateway"]
    cnf = ["[req]", "distinguished_name = dn", "prompt = no", "[dn]", "CN = unused",
           "[v3_ca]", "basicConstraints = critical,CA:TRUE,pathlen:0", "keyUsage = critical,keyCertSign,cRLSign",
           "subjectKeyIdentifier = hash"]
    for n in names:
        cnf += [f"[leaf_{n}]", "basicConstraints = critical,CA:FALSE", "keyUsage = critical,digitalSignature",
                "extendedKeyUsage = serverAuth", "subjectKeyIdentifier = hash", "authorityKeyIdentifier = keyid:always",
                f"subjectAltName = DNS:{SVC(n)},DNS:{n}.{NS}.svc"]
    write_private(WORK / "run" / "openssl.cnf", "\n".join(cnf) + "\n")
    c = str(WORK / "run" / "openssl.cnf")
    d = lambda f: str(run_dir / f)  # noqa: E731
    r.run([ossl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", d("ca.key")])
    r.run([ossl, "req", "-new", "-x509", "-key", d("ca.key"), "-out", d("ca.crt"), "-days", "7", "-sha256",
           "-subj", f"/CN=mcp-ce-demo local CA {run_id}", "-config", c, "-extensions", "v3_ca"])
    out = {"ca.crt": (run_dir / "ca.crt").read_text()}
    for n in names:
        r.run([ossl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", d(f"{n}.key")])
        r.run([ossl, "req", "-new", "-key", d(f"{n}.key"), "-out", d(f"{n}.csr"), "-subj", f"/CN={n}", "-config", c])
        r.run([ossl, "x509", "-req", "-in", d(f"{n}.csr"), "-CA", d("ca.crt"), "-CAkey", d("ca.key"),
               "-set_serial", "0x" + secrets.token_hex(12), "-days", "7", "-sha256", "-extfile", c,
               "-extensions", f"leaf_{n}", "-out", d(f"{n}.crt")])
        v = r.run([ossl, "verify", "-CAfile", d("ca.crt"), "-verify_hostname", SVC(n), d(f"{n}.crt")], check=False)
        if v.returncode != 0:
            die(f"generated certificate for {n} failed SAN/chain verification")
        bad = r.run([ossl, "verify", "-CAfile", d("ca.crt"), "-verify_hostname", "wrong.example", d(f"{n}.crt")], check=False)
        if bad.returncode == 0:
            die("SAN check unexpectedly accepted a wrong hostname")
        out[n] = ((run_dir / f"{n}.crt").read_text(), (run_dir / f"{n}.key").read_text())
    return out


def b64(s):
    return base64.b64encode(s.encode() if isinstance(s, str) else s).decode()


def secret_obj(name, data, typ="Opaque"):
    return {"apiVersion": "v1", "kind": "Secret", "type": typ,
            "metadata": {"name": name, "namespace": NS, "labels": {"app.kubernetes.io/part-of": NS}},
            "data": {k: b64(v) for k, v in data.items()}}


def deploy_demo(r, run_id):
    run_dir = WORK / "run" / run_id
    run_dir.mkdir(mode=0o700)
    try:
        certs = pki(r, run_dir, run_id)
    finally:
        shutil.rmtree(run_dir)  # private key files are not kept on disk; Secrets are built from memory
    tok = {k: secrets.token_urlsafe(32) for k in ("mcp_api", "fixture", "gw_mcp", "gw_producer", "gw_adapter")}
    whsec = "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()
    sha = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731
    mcp_cfg = {
        "apiTokens": {sha(tok["mcp_api"]): {"principal": "acme/demo-client", "tenant": "acme"}},
        "fixtureTokenSha256": sha(tok["fixture"]),
        "betaTargets": [ADAPTER_URL, GW_URL],
        "cloudevents": [{"principal": "acme/demo-client", "url": GW_URL, "bearer": tok["gw_mcp"], "consent": "operator"}],
        "sourceBase": f"https://{SVC('mcp-server')}",
    }
    nginx = (ROOT / "k8s" / "nginx.conf.tmpl").read_text()
    for ph, key in (("__MCP_DESTINATION_TOKEN__", "gw_mcp"), ("__PRODUCER_TOKEN__", "gw_producer"),
                    ("__ADAPTER_TOKEN__", "gw_adapter")):
        if nginx.count(ph) != 1:
            die(f"internal: gateway template must contain {ph} exactly once")
        nginx = nginx.replace(ph, tok[key])
    tls = lambda n: secret_obj(f"{n}-tls", {"tls.crt": certs[n][0], "tls.key": certs[n][1]}, "kubernetes.io/tls")  # noqa: E731
    items = [
        secret_obj("mcp-server-config", {"config.json": json.dumps(mcp_cfg)}),
        tls("mcp-server"), tls("beta-adapter"), tls("ce-gateway"),
        secret_obj("beta-adapter-whsec", {"whsec": whsec}),
        secret_obj("beta-adapter-gateway", {"bearer": tok["gw_adapter"]}),   # adapter's own publish bearer
        secret_obj("ce-gateway-config", {"nginx.conf": nginx}),
        secret_obj("demo-client-secrets", {"mcp-api-token": tok["mcp_api"], "fixture-token": tok["fixture"],
                                           "whsec": whsec, "gw-bearer-mcp": tok["gw_mcp"],
                                           "gw-bearer-producer": tok["gw_producer"]}),
    ]
    code = {p.name: p.read_text() for p in sorted((ROOT / "app").glob("*.py"))}
    cms = [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "demo-code", "namespace": NS}, "data": code},
           {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "demo-ca", "namespace": NS},
            "data": {"ca.crt": certs["ca.crt"]}}]
    ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS, "labels": {"app.kubernetes.io/part-of": NS}}}
    say(f"deploying demo apps for run {run_id}")
    apply_retry(r, ["-f", "-"], input=json.dumps(ns))
    apply_retry(r, ["--server-side", "--force-conflicts", "--field-manager=mcp-ce-demo", "-f", "-"],
                input=json.dumps({"apiVersion": "v1", "kind": "List", "items": items}), secret_io=True)
    del items, tok, whsec, mcp_cfg, nginx, certs
    apply_retry(r, ["-f", "-"], input=json.dumps({"apiVersion": "v1", "kind": "List", "items": cms}))
    apply_retry(r, ["-f", "-"], input=(ROOT / "k8s" / "demo.yaml").read_text().replace("__RUN__", run_id))
    for kind in ("broker/events", "inmemorychannels.messaging.knative.dev", "triggers.eventing.knative.dev"):
        sel = [kind] if "/" in kind else [kind, "--all"]
        r.kubectl("wait", "--for=condition=Ready", *sel, "-n", NS, "--timeout=300s")
    imc = r.kubectl("get", "inmemorychannels.messaging.knative.dev", "-n", NS, "-o", "name").stdout.split()
    check("broker backed by exactly one Ready InMemoryChannel; triggers Ready", len(imc) == 1, " ".join(imc))
    for a in APPS:
        r.kubectl("rollout", "status", f"deploy/{a}", "-n", NS, "--timeout=600s")
    deadline = time.time() + 120
    while time.time() < deadline:
        stale = r.kubectl("get", "pods", "-n", NS, "-l", f"app.kubernetes.io/part-of={NS},demo.run!={run_id}",
                          "-o", "name").stdout.split()
        if not stale:
            break
        time.sleep(2)
    else:
        die(f"pods from earlier runs still present: {stale}")
    say("fresh app pods for this run are ready (in-memory state reset)")


# ------------------------------------------------------------------------------ evidence

def pod(r, app):
    names = r.kubectl("get", "pods", "-n", NS, "-l", f"app.kubernetes.io/name={app}", "-o",
                      "jsonpath={.items[*].metadata.name}").stdout.split()
    if len(names) != 1:
        die(f"expected exactly one {app} pod, got {names}")
    return names[0]


def pod_ident(r, ns, selector):
    """Pod uid + restart count: a changed identity means earlier log offsets are meaningless."""
    return tuple(sorted(r.kubectl("get", "pods", "-n", ns, "-l", selector, "-o",
                                  "jsonpath={range .items[*]}{.metadata.name}:{.metadata.uid}:"
                                  "{.status.containerStatuses[0].restartCount} {end}").stdout.split()))


def gateway_snapshot(r):
    ident = pod_ident(r, NS, "app.kubernetes.io/name=ce-gateway")
    if len(ident) != 1:
        die(f"expected exactly one ce-gateway pod, got {ident}")
    logs = r.kubectl("logs", "-n", NS, ident[0].split(":")[0], "-c", "nginx").stdout
    lines = []
    for line in logs.splitlines():
        if line.startswith("{"):
            try:
                lines.append({k: ("" if v == "-" else v) for k, v in json.loads(line).items()})
            except ValueError:
                pass
    return ident, lines


def gateway_window(r, before, want, timeout=30):
    """Access-log lines written since `before` (same pod, same container restart), polled until at
    least `want` lines exist or the timeout passes. None if the gateway pod changed."""
    deadline = time.time() + timeout
    while True:
        ident, lines = gateway_snapshot(r)
        if ident != before[0]:
            return None
        new = lines[len(before[1]):]
        if len(new) >= want or time.time() > deadline:
            return new
        time.sleep(1)


def parse_failures(r):
    """(ingress pod identities, count of Knative parse-failure lines with the encoding error)."""
    ident = pod_ident(r, "knative-eventing", "eventing.knative.dev/brokerRole=ingress")
    if not ident:
        die("no Knative broker ingress pods found; refusing to judge parse-failure evidence")
    total = 0
    for item in ident:
        logs = r.kubectl("logs", "-n", "knative-eventing", item.split(":")[0], "--tail=-1").stdout
        total += sum(1 for l in logs.splitlines() if PARSE_FAIL_MSG in l and PARSE_FAIL_ERR in l)
    return ident, total


def parse_failure_delta(r, before, want, timeout=20):
    deadline = time.time() + timeout
    while True:
        ident, total = parse_failures(r)
        if ident != before[0] or total - before[1] >= want or time.time() > deadline:
            return ident, total - before[1]
        time.sleep(1)


def client_step(r, step, run_id):
    """Every step must exit 0, print exactly one RESULT for this step with failed == 0, and
    print at least one PASS and no FAIL. Anything else counts as a failed check."""
    say(f"client step: {step}")
    p = r.kubectl("exec", "-n", NS, pod(r, "test-client"), "-c", "main", "--", "python3", "-B",
                  "/app/test_client.py", step, run_id, check=False, timeout=420)
    results = []
    for line in p.stdout.splitlines():
        if line.startswith("RESULT "):
            try:
                results.append(json.loads(line[7:]))
            except ValueError:
                results.append(None)
        else:
            print(line)
    passed = sum(line.startswith("  PASS [") for line in p.stdout.splitlines())
    failed = sum(line.startswith("  FAIL [") for line in p.stdout.splitlines())
    RESULTS.extend([True] * passed + [False] * failed)
    res = results[0] if len(results) == 1 and isinstance(results[0], dict) else {}
    ok = (p.returncode == 0 and res.get("step") == step and res.get("failed") == 0 and passed > 0 and failed == 0)
    check(f"client step {step}: exit 0, one RESULT, no failures", ok,
          f"exit={p.returncode} results={len(results)} pass={passed} fail={failed}")
    if not ok and p.stderr:
        print((p.stderr or "")[-1500:])
    if not ok:
        die(f"client step {step} failed; see the check output above or .work/checks.log when presenting")
    return res


def run_demo(r, run_id, show=None):
    discovery = client_step(r, "preflight", run_id)
    triggers = json.loads(r.kubectl("get", "triggers.eventing.knative.dev", "-n", NS, "-o", "json").stdout)["items"]
    filters = {t["spec"]["subscriber"]["ref"]["name"]: t["spec"]["filter"]["attributes"] for t in triggers}
    event = discovery["event"]
    check("deployed monitor Trigger matches events/list",
          filters.get("monitor") == {"type": event.get("cloudEventsType", event["name"])}, str(filters))
    if show:
        show.start(r, NS, filters, discovery)

    gw0, kn0 = gateway_snapshot(r), parse_failures(r)
    res = client_step(r, "path1", run_id)
    probes = res.get("probes") or []
    check("path1 reported the full probe set", len(probes) == EXPECTED_PROBES and
          len({pr["probe"] for pr in probes}) == EXPECTED_PROBES, f"probes={len(probes)} expected={EXPECTED_PROBES}")
    lines = gateway_window(r, gw0, EXPECTED_PROBES + 1)   # + the live Beta challenge POST
    check(f"gateway pod unchanged during path1; log window has exactly {EXPECTED_PROBES + 1} lines "
          f"({EXPECTED_PROBES} probes + live challenge)", lines is not None and len(lines) == EXPECTED_PROBES + 1,
          f"lines={None if lines is None else len(lines)}")
    lines = lines or []
    by_probe = {}
    for l in lines:
        by_probe.setdefault(l["probe"], []).append(l)
    for pr in probes:
        got = by_probe.get(pr["probe"], [])
        ok = len(got) == 1 and got[0]["status"] == pr["status"] and got[0]["upstream_status"] == pr["upstream"] \
            and got[0]["content_type"] == pr["content_type"] and got[0]["caller"] == pr["caller"]
        check(f"nginx log {pr['probe'].split('-', 1)[1]}: status={pr['status']} upstream={pr['upstream'] or 'none'} "
              f"type={pr['content_type'] or 'none'} caller={pr['caller'] or 'none'}", ok,
              json.dumps({k: got[0][k] for k in ("status", "upstream_status", "content_type", "caller")}) if got else "missing")
    chal = [l for l in lines if l["webhook_id"].startswith("msg_verification_") and not l["probe"]]
    check("nginx log: live Beta challenge POST (no bearer) -> 401, never proxied", len(chal) == 1 and chal[0]["status"] == "401"
          and chal[0]["upstream_status"] == "" and chal[0]["content_type"] == "application/json" and chal[0]["caller"] == "",
          json.dumps(chal[0]) if chal else "missing")
    want = res.get("expected_knative_parse_failures", -1)
    id1, delta = parse_failure_delta(r, kn0, want)
    check(f"Knative ingress logged '{PARSE_FAIL_ERR}' parse failures exactly once per shape probe (same pods)",
          want == 4 and id1 == kn0[0] and delta == want, f"delta={delta} expected={want} same_pods={id1 == kn0[0]}")
    kn_path1 = (id1, kn0[1] + delta)
    if show:
        show.direct(res, lines, delta, PARSE_FAIL_ERR)

    gw0 = gateway_snapshot(r)
    res = client_step(r, "path2", run_id)
    want = res.get("expected_adapter_forwards", -1)
    lines = gateway_window(r, gw0, max(want, 0))
    check("nginx log: Beta adapter forwards = 3 binary-mode POSTs (application/json), caller=beta-adapter, 202/202",
          want == 3 and lines is not None and len(lines) == want and all(
              l["caller"] == "beta-adapter" and l["method"] == "POST" and l["content_type"] == "application/json"
              and l["ce_type"] and l["ce_id"] and l["status"] == "202" and l["upstream_status"] == "202"
              and not l["webhook_id"] and not l["probe"]
              for l in lines), f"lines={None if lines is None else len(lines)} expected={want}")
    id2, delta = parse_failure_delta(r, kn_path1, 0, timeout=0)
    check("Knative ingress: no parse failures for the adapter's forwards", id2 == kn_path1[0] and delta == 0,
          f"delta={delta}")
    if show:
        show.adapter(res, lines)

    say("removing the Beta adapter (Deployment + Service) before the native path")
    deleted = r.kubectl("delete", "deployment/beta-adapter", "service/beta-adapter", "-n", NS,
                        "--wait=true", "--timeout=120s")
    deadline, left = time.time() + 90, ["?"]
    while time.time() < deadline and left:
        left = r.kubectl("get", "deploy,svc,pods", "-n", NS, "-l", "app.kubernetes.io/name=beta-adapter", "-o", "name").stdout.split()
        time.sleep(1 if left else 0)
    if not check("Beta adapter Deployment, Service and Pods are absent", not left, " ".join(left)):
        die("adapter still present; refusing to run the native path")
    if show:
        show.removed(r, NS, deleted.stdout)

    gw0 = gateway_snapshot(r)
    res = client_step(r, "path3", run_id)
    want = res.get("expected_ce_posts", -1)
    lines = gateway_window(r, gw0, max(want, 0))
    check("nginx log: every native delivery is POST application/cloudevents+json, caller=mcp-server, 202/202",
          want == 6 and lines is not None and len(lines) == want and all(
              l["content_type"] == "application/cloudevents+json" and l["status"] == "202" and l["upstream_status"] == "202"
              and l["caller"] == "mcp-server" and l["method"] == "POST" and not l["webhook_id"] and not l["probe"]
              for l in lines), f"posts={None if lines is None else len(lines)} expected={want}")
    id3, delta = parse_failure_delta(r, kn_path1, 0, timeout=0)
    check("Knative ingress: no parse failures during adapter or native paths (same pods as path1)",
          id3 == kn_path1[0] and delta == 0, f"delta={delta}")

    if show:
        show.native(res, lines)
    receipts = client_step(r, "final", run_id)
    if show:
        show.consumers(receipts)


# ------------------------------------------------------------------------------ commands

def require_tools(*tools):
    for tool in tools:
        if not shutil.which(tool):
            die(f"required tool not found on PATH: {tool}")


def cmd_demo(mode="demo"):
    t0 = time.time()
    ossl = os.environ.get("OPENSSL", "openssl")
    require_tools("docker", "k3d", "kubectl", "curl", ossl)
    ensure_work()
    docker_host = discover_docker_host()
    r = Runner(docker_host)
    ver = r.run([ossl, "version"]).stdout
    if not re.match(r"OpenSSL [34]\.", ver):
        die(f"OpenSSL 3.x/4.x required (found: {ver.strip()}); set OPENSSL=/path/to/openssl")
    kv = r.k3d("version").stdout
    if "v5.9.0" not in kv:
        say("warning: tested with k3d v5.9.0")
    st = ensure_cluster(r, docker_host)
    ensure_knative(r)
    # A prepared run is single-use, including after an interruption or failed assertion.
    prepared = st.pop("prepared_run", None)
    if prepared:
        save_state(st)
    if mode == "present" and prepared:
        run_id = prepared
        if not isinstance(run_id, str) or not re.fullmatch(r"r[0-9]{10}[0-9a-f]{4}", run_id):
            die("invalid prepared run; run make prepare again")
        say(f"using prepared run {run_id}")
    else:
        run_id = "r" + time.strftime("%m%d%H%M%S") + secrets.token_hex(2)
        deploy_demo(r, run_id)
        if False in RESULTS:
            die("demo resources not ready")
    if mode == "prepare":
        st["prepared_run"] = run_id
        save_state(st)
        say("ready for make present")
        return
    if mode == "present":
        say("Full assertions: .work/checks.log (removed by make down)")
        show = Walkthrough(sys.stdout, RESULTS)
        with (WORK / "checks.log").open("w", buffering=1) as log, redirect_stdout(log):
            run_demo(r, run_id, show)
    else:
        run_demo(r, run_id)
    failed = RESULTS.count(False)
    print()
    print(f"SUMMARY run={run_id} checks={len(RESULTS)} passed={RESULTS.count(True)} failed={failed} "
          f"elapsed={time.time() - t0:.0f}s")
    sys.exit(1 if failed else 0)


def cmd_status():
    ensure_work()
    st = load_state()
    if not st:
        say("no cluster recorded for this workspace")
        return
    docker_host = discover_docker_host()
    if st.get("docker_host") != docker_host:
        die("Docker endpoint differs from the one recorded at creation")
    r = Runner(docker_host)
    containers, vols, nets = verify_ownership(r, st, require_running=True)
    refresh_kubeconfig(r, st)
    say(f"cluster {st['cluster']} verified: containers={[c['name'] for c in containers]} "
        f"volumes={[v['name'] for v in vols]} networks={nets}")
    say(f"kubectl --kubeconfig {KCFG.relative_to(ROOT)} --cache-dir {(WORK / 'home/.kube/cache').relative_to(ROOT)} "
        f"--context k3d-{st['cluster']} get pods -n {NS}")


def remove_work():
    if WORK.is_symlink() or not WORK.is_dir() or WORK.resolve() != ROOT / ".work":
        die(f"{WORK} is not this project's private directory; not deleting it")
    shutil.rmtree(WORK)


def cmd_down():
    if WORK.is_symlink():
        die(f"{WORK} must not be a symlink")
    st = load_state()
    if not st:
        say("no cluster recorded for this workspace; nothing deleted (./.work, if present, is left as is)")
        return
    require_tools("docker", "k3d")
    ensure_work()
    docker_host = discover_docker_host()
    if st.get("docker_host") != docker_host:
        die("Docker endpoint differs from the one recorded at creation; refusing")
    r = Runner(docker_host)
    containers, vols, nets = verify_ownership(r, st, require_running=False)
    if containers:   # verify_ownership guarantees the owner-labelled server is among them
        say(f"deleting owned k3d cluster {st['cluster']}")
        r.k3d("cluster", "delete", st["cluster"], timeout=300)
    elif nets:
        die(f"network {nets} remains without an owned server container; not removed automatically")
    left = cluster_resources(r, st["cluster"])
    if any(left):
        die(f"leftovers remain (not removed automatically): {left}")
    remove_work()
    say("teardown complete: owned cluster removed, ./.work deleted")


if __name__ == "__main__":
    cmds = {"demo": cmd_demo, "prepare": lambda: cmd_demo("prepare"), "present": lambda: cmd_demo("present"),
            "down": cmd_down, "status": cmd_status}
    if len(sys.argv) != 2 or sys.argv[1] not in cmds:
        die("usage: demo.py demo|prepare|present|down|status")
    try:
        cmds[sys.argv[1]]()
    except KeyboardInterrupt:
        die("interrupted; run make status to inspect the cluster or make down to remove it")
