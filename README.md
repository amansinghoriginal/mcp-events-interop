# MCP Events interoperability

Practical demonstrations of MCP Events interoperability with existing event-driven infrastructure.

Both experiments use the same Python MCP server and HTTPS sender. The opt-in CloudEvents delivery profile is a [proposal](https://github.com/modelcontextprotocol/ext-events/pull/35), not part of the published MCP Events specification. See [issue #33](https://github.com/modelcontextprotocol/ext-events/issues/33) for the motivation.

| Experiment | Publishing path | Requirements |
| --- | --- | --- |
| [Knative Eventing](knative/) | HTTPS gateway to a local Knative Broker | Docker and k3d |
| [Azure Event Grid](azure-event-grid/) | Direct HTTPS POST to a managed namespace topic | Azure CLI, Bicep and a billable subscription |

## Knative Eventing

Can an existing broker route incidents to a monitoring service and an MCP client without an MCP-specific adapter?

The [Knative demo](knative/) compares the default MCP webhook with and without an adapter, then removes the adapter and sends structured CloudEvents through the same HTTPS gateway to the same Knative Broker. It shows what the broker accepts and what each consumer actually receives.

### Run locally

With Docker running and the [prerequisites](knative/README.md#run-it) installed:

```sh
cd knative
make prepare
make present
make down
```

Press Enter between stages. For an unattended run with full diagnostics, use `make demo` instead of `make prepare` and `make present`.

## Azure Event Grid

The [Azure demo](azure-event-grid/) tests direct delivery without a translation service or customer-managed gateway. It compares signed and authorized requests, checks the contents of both queue subscriptions, and lets a real delivery lock expire to test redelivery.

With the [Azure prerequisites and permissions](azure-event-grid/README.md#prerequisites) in place, run `make -C azure-event-grid demo` from the repository root. This creates **billable resources** in the selected Azure subscription and removes the temporary resource group after the experiment.
