"""One disposable Event Grid namespace per run. No Azure credentials in deployment state."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

ROOT = Path(__file__).resolve().parent
STATE = ROOT / ".work" / "run.json"
SCOPE = "https://eventgrid.azure.net/.default"


def az(*args, timeout=90):
    env = dict(os.environ, AZURE_CORE_COLLECT_TELEMETRY="0", AZURE_AUTO_UPGRADE_ENABLE="no",
               AZURE_EXTENSION_USE_DYNAMIC_INSTALL="no")
    result = subprocess.run(["az", *args, "--only-show-errors", "--output", "json"],
                            env=env, cwd=ROOT, capture_output=True, timeout=timeout)
    if result.returncode:
        # CLI diagnostics can contain identities and request bodies. Only report service error codes.
        codes = re.findall(rb'(?:Code: |\()([A-Z][A-Za-z]{3,60})(?:\)|\s)', result.stderr)
        detail = ", ".join(dict.fromkeys(c.decode() for c in codes))
        raise RuntimeError(f"az {' '.join(args[:2])} failed: {detail or 'check az login, permissions and region'}")
    return json.loads(result.stdout) if result.stdout.strip() else None


def subscription():
    account = az("account", "show", "--query", "{id:id,cloud:environmentName,state:state}")
    if account["cloud"] != "AzureCloud" or account["state"] != "Enabled":
        raise RuntimeError("Select an enabled public Azure subscription with az account set.")
    return account["id"]


def fingerprint(sub):
    return hashlib.sha256(sub.encode()).hexdigest()


def target_host(name, location, hostname):
    pattern = rf"{re.escape(name)}\.{re.escape(location)}-[0-9]+\.eventgrid\.azure\.net"
    if not isinstance(hostname, str) or not re.fullmatch(pattern, hostname):
        raise RuntimeError("Unexpected namespace host. No credentials sent.")
    return hostname


class Trial:
    def __init__(self, sub, run, owner):
        if not re.fullmatch("[0-9a-f]{16}", run) or not re.fullmatch("[0-9a-f]{32}", owner):
            raise RuntimeError("Invalid trial state; refusing to use it.")
        self.sub = sub
        self.group = "rg-mcpce-" + run
        self.namespace = "mcpce" + run
        self.owner = owner

    def cli(self, *args, **kwargs):
        return az(*args, "--subscription", self.sub, **kwargs)

    @classmethod
    def load(cls):
        if not STATE.exists():
            return None
        if STATE.is_symlink() or STATE.parent.is_symlink():
            raise RuntimeError("Refusing a linked trial state path.")
        saved = json.loads(STATE.read_text())
        sub = subscription()
        if saved["subscription"] != fingerprint(sub):
            raise RuntimeError("Switch back to the Azure subscription used for this run.")
        return cls(sub, saved["run"], saved["owner"])

    @classmethod
    def reserve(cls):
        if STATE.parent.is_symlink() or STATE.exists():
            raise RuntimeError("Trial state already present. Check make status and make down first.")
        sub = subscription()
        run, owner = secrets.token_hex(8), secrets.token_hex(16)
        trial = cls(sub, run, owner)
        if trial.exists() is not False:
            raise RuntimeError("Generated group name already exists. Nothing modified.")
        STATE.parent.mkdir(mode=0o700, exist_ok=True)
        with STATE.open("x") as file:
            json.dump({"subscription": fingerprint(sub), "run": run, "owner": owner}, file)
        return trial

    def exists(self):
        return self.cli("group", "exists", "--name", self.group)

    def status(self):
        info = self.cli("group", "show", "--name", self.group, "--query", "{tags:tags,state:properties.provisioningState}")
        if (info["tags"] or {}).get("mcpEventsTrial") != self.owner:
            raise RuntimeError("Group ownership tag mismatch. Refusing to modify the group.")
        return info["state"]

    def deploy(self, location):
        print(f"Creating {self.group} in {location} (Event Grid Standard, 1 TU)", flush=True)
        self.cli("group", "create", "--name", self.group, "--location", location,
                 "--tags", "mcpEventsTrial=" + self.owner, "--query", "name")
        self.status()
        print("Deploying the topic, two queue subscriptions and namespace-scoped data roles...", flush=True)
        host = self.cli("deployment", "group", "create", "-g", self.group, "--name", "mcp-interop",
                        "--template-file", "main.bicep", "--parameters", "namespaceName=" + self.namespace,
                        "--query", "properties.outputs.hostname.value", "--no-prompt", timeout=900)
        return target_host(self.namespace, location, host)

    def token(self):
        result = self.cli("account", "get-access-token", "--scope", SCOPE,
                          "--query", "{token:accessToken,expires:expires_on}")
        if not result["token"] or int(result["expires"]) < time.time() + 600:
            raise RuntimeError("Event Grid token missing or near expiry. Refresh az login.")
        return result["token"]

    def down(self):
        if self.exists():
            if self.status() != "Deleting":
                resources = self.cli("resource", "list", "-g", self.group, "--query", "[].id")
                ns = (f"/subscriptions/{self.sub}/resourceGroups/{self.group}/providers/"
                      f"Microsoft.EventGrid/namespaces/{self.namespace}").lower()
                allowed = {ns, ns + "/topics/incidents",
                           ns + "/topics/incidents/eventsubscriptions/client",
                           ns + "/topics/incidents/eventsubscriptions/monitor"}
                if any(r.lower() not in allowed for r in resources):
                    raise RuntimeError("Unexpected resources in this group; refusing automatic deletion.")
                print(f"Deleting {self.group} and its scoped resources...", flush=True)
                self.cli("group", "delete", "-n", self.group, "--yes", "--no-wait")
            self.cli("group", "wait", "-n", self.group, "--deleted", "--interval", "10",
                     "--timeout", "900", timeout=940)
        if self.exists() is not False:
            raise RuntimeError("Deletion not confirmed. Retry make down.")
        STATE.unlink()
        print(f"Confirmed absent: {self.group}", flush=True)
