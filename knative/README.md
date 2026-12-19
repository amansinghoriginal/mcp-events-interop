# MCP webhook delivery to Knative Eventing

Can an existing CloudEvents broker route incidents to both a monitoring service and an MCP client without an MCP-specific adapter?

This local experiment compares the [Beta webhook](https://github.com/modelcontextprotocol/ext-events/blob/537c03d0815f422ce2b347651185164d53abbd32/specification/beta/events/events.mdx) with the **proposed** opt-in profile in [PR #35](https://github.com/modelcontextprotocol/ext-events/pull/35) ([revision used here](https://github.com/modelcontextprotocol/ext-events/blob/c1e2f40e78a563dd93718d19142abb224c6b127f/specification/beta/events/events.mdx#L667-L762), [motivation](https://github.com/modelcontextprotocol/ext-events/issues/33)). This is not an official SDK or a conformance suite.

| Delivery to the same HTTPS gateway and Knative Broker | What to look for |
| --- | --- |
| Default, no adapter | The gateway rejects the signed challenge. Separate authorized requests isolate a second problem: the broker cannot decode the default JSON bodies. |
| Default, with adapter | An MCP-aware service answers the challenge, verifies signatures and translates incidents and subscription notices to CloudEvents. |
| Proposed `cloudevents` profile | After deleting the adapter, the server publishes structured CloudEvents through the gateway. Standard Knative Triggers route them to the same consumers. |

The change removes an MCP-specific service, not the gateway, authorization, endpoint consent or routing configuration. The monitor understands incidents. Only the MCP client needs to interpret subscription IDs, cursors, gaps and terminations.

## Run it

Bare `make` prints help. To run the walkthrough from this directory, start your container runtime first:

```sh
make prepare   # Before screen sharing: create a local cluster, install Knative, deploy fresh pods
make present   # Run the live experiment. Press Enter between stages.
make status    # Show the isolated kubectl command for this cluster
make down      # Remove this demo's cluster and private local state
```

`make present` also works without preparation, but then setup happens on screen. Each prepared deployment is consumed once. After changing the source, interrupting a run or rehearsing, run `make prepare` again to stage fresh applications. No subscription needs to stay alive between prompts. With non-interactive stdin the walkthrough runs without pauses.

`make present` runs the same delivery checks as `make demo`. It shows selected fields from live RPCs, serialized POST bodies, gateway and broker evidence, and independent consumer receipts. Full assertions are in `.work/checks.log` until the next presentation or teardown. Follow them in a second terminal with `tail -f .work/checks.log` once the presentation starts.

| Command | Purpose |
| --- | --- |
| `make demo` | Run the entire experiment unattended with verbose diagnostics. A failed assertion or deployment exits nonzero. |
| `make test` | Run the Python fixtures without Docker. One test opens an ephemeral loopback port. |
| `make status` | Verify ownership and print the cluster-specific `kubectl` command, or report no recorded cluster. |

**Prerequisites:** Python 3.9+ (standard library), the Docker CLI with a local Docker-compatible Unix socket, k3d, kubectl, OpenSSL 3 or 4, curl and make. Tested on Apple Silicon with Docker Desktop and with Podman, using k3d 5.9.0 and kubectl 1.36.1. If `openssl version` reports LibreSSL, set `OPENSSL` to the path of an OpenSSL executable. Allow a few minutes for initial image downloads. No cloud account, registry credentials, Helm, Knative Serving or local image build is required.

**Podman on macOS:** [k3d's Podman support](https://k3d.io/stable/usage/advanced/podman/) is experimental. This demo also ran on Podman 6.2.1 with a rootful Linux VM, 4 CPUs and 8 GiB RAM. With your machine running, replace `MACHINE` below with its name. Use the same shell for setup, the demo and teardown. This selects the socket for this shell only; the driver still uses the `docker` CLI.

```sh
socket=$(podman machine inspect MACHINE --format '{{.ConnectionInfo.PodmanSocket.Path}}') &&
  test -S "$socket" && export DOCKER_HOST="unix://$socket"
```

## Topology

```mermaid
flowchart LR
  Client["Test client"] -->|events/subscribe| Server["Demo MCP server"]
  Server -.->|1. Signed challenge| Gateway["nginx: HTTPS + bearer"]
  Server -->|2. Signed webhook| Adapter["MCP adapter"]
  Adapter -->|Binary CloudEvent| Gateway
  Server ==>|3. Structured CloudEvent| Gateway
  Producer["Ordinary producer"] -->|CloudEvent| Gateway
  Gateway -->|HTTP| Broker["Knative Broker"]
  Broker -->|Filter by incident type| Monitor["Monitor"]
  Broker -->|Filter by tenant source| Sink["MCP client sink"]
```

The [driver](demo.py) installs Knative Eventing v1.24.1 from checksum-verified manifests. The [Kubernetes resources](k8s/demo.yaml) use an MTChannelBasedBroker, one InMemoryChannel and two Triggers. [Stock nginx](k8s/nginx.conf.tmpl) checks a separate bearer per publisher, strips authorization and proxies the request without rewriting the body. The gateway-to-broker hop is plain HTTP inside the cluster, with a NetworkPolicy on broker ingress.

The [server](app/mcp_server.py) implements `server/discover`, `events/list`, `events/subscribe` and `events/unsubscribe` over JSON-RPC/HTTPS. It advertises `webhookProfiles: ["cloudevents"]` and the incident routing type. Omit `delivery.profile` to select the default signed webhook. Select `delivery.profile: "cloudevents"` without `delivery.secret` for the proposed path. The subscription key includes the selected profile; refresh and unsubscribe repeat that choice. Unrecognized and explicit null profiles are invalid, not a fallback.

## What the evidence shows

**1. Default webhook, no adapter.** The gateway requires a destination bearer. The signed verification POST has no bearer and gets `401` before reaching the broker. This is a property of this gateway configuration, not a Knative response or a universal restriction on default webhooks.

To separate authorization from encoding, the [test client](app/test_client.py) obtains four signed bodies from the server and explicitly adds the destination bearer to each probe. Knative rejects verification, incident, gap and termination bodies with `400`. The driver counts matching `unknown Message encoding` errors in the same ingress pods. These probes are not deliveries from a successful subscription. Ordinary structured and binary CloudEvents are accepted through the same gateway.

**2. Default webhook, with adapter.** The [adapter](app/beta_adapter.py) verifies the raw-body [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md) HMAC and timestamp, echoes the challenge locally, deduplicates by webhook ID and publishes binary CloudEvents using its own bearer. The P1 incident `INC-2001`, a gap and a termination reach the broker. The server filters out P3. The driver deletes the adapter Deployment and Service and verifies that no adapter pods remain before running the next path.

**3. Proposed profile, no adapter.** The server sends one [structured JSON CloudEvent](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/formats/json-format.md) per HTTPS POST. The server checks prior operator approval for the configured principal and exact URL. The destination bearer is separate from the MCP API credential. Six POSTs receive `202` from the broker. That means accepted, not processed. The driver also reads both consumers' state:

| Input | [Monitor](app/monitor.py): incident type | [MCP client](app/client_sink.py): tenant source |
| --- | --- | --- |
| `INC-1234`, P1 | Two receipts for the same `(source, id)` | One per matching subscription (P1 and all incidents), with independent cursors |
| `INC-1235`, P3, deliberately posted twice | Two receipts | Only the all-incidents subscription; process once and ignore the duplicate |
| Gap on all incidents | None | Store the fresh cursor from `data.cursor` only |
| Termination on P1 | None | Mark P1 terminated and retain the error |

Knative may change the [HTTP encoding](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/bindings/http-protocol-binding.md) on forwarding. The client accepts binary or structured mode and deduplicates within a subscription, not globally. Deduplicating before routing would risk losing a legitimate second delivery.

## Measured runs

In the original two local runs the monitor received seven business deliveries across five distinct identities, plus a separately counted readiness canary. The MCP sink received nine deliveries: five business deliveries including one deliberate duplicate, and four notices. The driver checks these counts and payloads independently on every run. They describe this scenario, not throughput or reliability.

## Inspect the running experiment

Run `make status` and copy the printed `kubectl` command **including its kubeconfig, cache and context flags**. Keep `-n mcp-ce-demo` and replace `get pods` with `get broker,trigger,inmemorychannel`, `logs deploy/monitor`, `logs deploy/client-sink` or `logs deploy/ce-gateway`. The [walkthrough](walkthrough.py) displays abbreviated commands; the driver supplies the isolated context.

The cluster API binds only to loopback. The driver never switches the default Kubernetes context. It checks the cluster's random owner label and Docker endpoint before reuse or teardown. `.work/` is private and ignored by Git. It contains the kubeconfig, cached manifests and local runtime state. Do not share it. Certificates and bearer tokens are generated for each deployment. The source tree contains no live credentials.

If setup is interrupted, run `make down` before retrying. Cleanup needs Python, make, Docker and k3d, not OpenSSL, curl or kubectl. If ownership checks fail, stop and inspect the recorded Docker context and cluster rather than deleting resources by name. If downloads fail, check access to GitHub and the image registries; do not bypass the manifest hashes. Teardown does not prune Docker's image cache.

## Limits

- Incidents, gaps, revocations and the repeated POST are injected through separately authorized fixture endpoints. They are not MCP methods or a simulated broker. The duplicate is deliberate, not evidence of a production retry or outage.
- The server serializes delivery. Application state and the broker channel are in memory. There is no durable replay, scale, ordering or restart guarantee. A long `Retry-After` blocks further sends to that URL until its deadline; the demo flags possible loss rather than operating a persistent retry queue.
- The live target uses **prior approval**, not an `OPTIONS` grant. nginx rejects the authenticated `OPTIONS` probe with `405` before it reaches Knative. [Host fixtures](tests/test_fixtures.py) use a fake clock and transport for the [CloudEvents handshake](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/http-webhook.md), rate grants, `410` retirement, `429` backoff, expiry and same-URL profile coexistence. These are not Knative capabilities demonstrated by this run.
- The gateway authenticates publication, not the event's `source`. Trigger filters are routing rules, not a tenant isolation boundary. This trusted local setup does not provide end-to-end signatures, OAuth credential renewal or production callback validation.
