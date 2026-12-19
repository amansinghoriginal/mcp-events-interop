# MCP webhooks directly into Azure Event Grid

Can the same MCP sender that works with Knative publish incidents and subscription notices to a managed broker without a custom adapter? This experiment runs the [Knative demo's MCP server](../knative/app/mcp_server.py) locally and sends individual structured CloudEvents directly to an Azure Event Grid **Standard namespace topic**. It uses the [proposed opt-in webhook profile](https://github.com/modelcontextprotocol/ext-events/pull/35) ([tested revision](https://github.com/modelcontextprotocol/ext-events/blob/c1e2f40e78a563dd93718d19142abb224c6b127f/specification/beta/events/events.mdx#L667-L762)), not an official MCP SDK.

```text
Local MCP server              Azure Event Grid                    Local readers
                       +-------------------------------+
                       |           +-- type filter ----+-- pull --> Monitor
  HTTPS + Entra ------>+  Topic ---+                   |
                       |           +-- source filter --+-- pull --> MCP client
                       +-------------------------------+
```

Arrows show data flow. The server publishes to Azure, not to a gateway or translation service. The local readers initiate the pulls and acknowledge deliveries independently. These are Azure queue operations, not MCP polling.

## Prerequisites

- Clone the whole repository, not just this subdirectory. The demo imports the server, transport, signature helpers and [client handler](../knative/app/client_sink.py) from `../knative/app/`. No Kubernetes cluster, Docker, publishing SDK or Python packages are needed.
- Python 3.9+, make, OpenSSL 3 or 4, Azure CLI with Bicep installed. Tested with Azure CLI 2.88.0 and Bicep 0.50.24. Use a recent Bicep CLI with [`deployer()`](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/bicep-functions-deployment#deployer) support. On macOS, if `openssl version` reports LibreSSL, set `OPENSSL` to the path of an OpenSSL executable.
- An enabled public Azure subscription with `Microsoft.EventGrid` registered. Choose a region that supports Event Grid namespaces and allows public HTTPS access from your machine.
- Permission to create and delete a resource group, deploy Event Grid resources, and create role assignments on the new namespace. For example, Contributor plus Role Based Access Control Administrator with appropriate scope. The template grants the deploying principal **EventGrid Data Sender** and **EventGrid Data Receiver** on this namespace only. No subscription-wide assignments are created.

## Run

**Cost:** This uses a real, billable namespace with one throughput unit. [Event Grid Standard pricing](https://azure.microsoft.com/en-us/pricing/details/event-grid/) includes time-based capacity charges even while idle, plus any billable operations. No Container Apps, registry, storage account or monitoring workspace is provisioned.

Bare `make` prints help. Only `make demo` provisions resources. The runner prepares its temporary loopback certificate and compiles the Bicep template before creating the group.

```sh
cd azure-event-grid
az login
az account show --query '{subscription:name,state:state}' -o table
az provider show --namespace Microsoft.EventGrid --query registrationState -o tsv
az bicep version
make demo
```

Use `az account set --subscription "<name-or-id>"` to change subscriptions **before** running the demo. If Bicep is missing, run `az bicep install`. The demo does not change your selected subscription or register providers. The default region is `westus2`; override it with, for example, `LOCATION=eastus make demo`.

Allow several minutes for provisioning, authorization propagation, queue reads, a deliberate 65-second lock wait and resource deletion. A successful run ends with `PASS: Azure Event Grid experiment and cleanup complete.` Each run uses a fresh group and namespace. Run `make test` for the offline tests without signing in or creating any resources.

## What to look for

The [Bicep template](main.bicep) uses the `2025-02-15` management API. It provisions one topic, `incidents`, with one-day retention and two independent queue subscriptions. `monitor` filters on `com.example.incident.created`; `client` filters on the synthetic tenant source `https://mcp.example.com/tenants/acme`. The two **MCP subscriptions** below are separate: they determine which messages the server publishes, not which queues receive them.

### 1. Check the filters

Both queues must preserve an empty cursor (`mcpcursor: ""`) and distinguish it from an omitted one. A third incident from another source must reach only monitoring. Expected receipts: **3 monitor, 2 client**.

### 2. Separate authorization from format

| Request to the same topic | Expected HTTP status |
| --- | --- |
| Default signed MCP verification challenge, no destination bearer | 401, so the subscription fails |
| Four signed default JSON probes with a bearer: verification, incident, gap, termination | 400 each |
| Signed structured CloudEvent without a bearer | 401 |
| Identical signed CloudEvent with only the destination bearer added | 200, one copy on each queue |

The four probes are separate diagnostic requests, not deliveries from a failed subscription. The paired CloudEvent requests use identical bytes and signature. This tests authorization, not whether Event Grid validates Standard Webhooks signatures. The observed HTTP errors are specific to this endpoint, not general MCP requirements.

### 3. Exercise the proposed profile

The [local driver](demo.py) makes JSON-RPC calls over loopback HTTPS for discovery, listing, subscription, refresh and cancellation. It injects synthetic incidents, a deliberate repeat and notices into the server. The existing sender posts `application/cloudevents+json` to the [single-event publish endpoint](https://learn.microsoft.com/en-us/rest/api/eventgrid/namespace/publish-cloud-event/publish-cloud-event?view=rest-eventgrid-namespace-2024-06-01), with no Azure-specific request envelope. The observer checks the outgoing requests without rewriting them.

| Input | Direct POSTs | Monitor | Client |
| --- | ---: | ---: | ---: |
| P1 incident, matching P1-only and all-incidents subscriptions | 2 | 2 | 2 |
| P3 incident on all-incidents, deliberately sent twice | 2 | 2 | 2 |
| Gap on all-incidents | 1 | 0 | 1 |
| Termination on P1-only | 1 | 0 | 1 |
| **Total** | **6** | **4** | **6** |

The experiment requires one sender attempt and one HTTP 200 per delivery. A timeout followed by a successful retry fails this check. The deliberate P3 repeat is a separate send. After 15 seconds without polling either queue, the [pull reader](event_grid.py) compares all ten received event objects with what was sent, including extension values and duplicate counts, not property order or raw bytes. Each batch is acknowledged after comparison. The client then analyzes the captured occurrences before the notices; this is not a delivery ordering guarantee.

The two P1 copies have the same `(source, id)` but different subscription IDs and cursors. Both must be processed. Only the repeated P3 delivery is ignored. The gap cursor comes from `data.cursor` and is used to refresh the surviving subscription. Neither notice carries `mcpcursor`.

### 4. Let a real Azure lock expire

Separate from the deliberate repeat, the MCP server publishes one P2 incident **once**. The monitor acknowledges its copy. The client processes its own copy without acknowledging it. After the 60-second lock expires, the client must receive the same event with a different lock and `deliveryCount` increasing from 1 to 2. It ignores the duplicate work and acknowledges the second delivery. A final receive on each queue checks for unexpected messages. This tests [broker redelivery](https://learn.microsoft.com/en-us/azure/event-grid/pull-delivery-overview), not MCP replay or exactly-once processing.

## Credentials and cleanup

The demo uses the Azure CLI sign-in to obtain a short-lived Event Grid token in memory. The test's MCP credential and signing secret are freshly generated and unrelated to Azure. The destination is the exact topic URL returned by the deployment, with prior operator consent. The server never forwards the MCP credential. No live `OPTIONS` exchange or managed identity is demonstrated. Source filters are routing rules, not proof of sender identity.

The runner creates a new `rg-mcpce-...` group and attempts teardown on success, error or Ctrl+C. Its ignored `.work/run.json` contains a random run suffix, an ownership marker and a subscription fingerprint, not an access token. Don't add anything else to the group or remove this file while resources exist.

```sh
make status   # Check the recorded trial in the selected subscription
make down     # Retry cleanup after an interruption
```

If cleanup fails, switch back to the original subscription and retry `make down`. If the group has unexpected resources or its ownership tag has changed, inspect it manually rather than forcing deletion. If the machine or checkout was lost, locate the specific group printed at startup in the Azure portal. Confirm ownership before removing it. Azure capacity charges continue until the namespace is removed.
