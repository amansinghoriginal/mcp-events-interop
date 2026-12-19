# MCP Events interoperability

Practical demonstrations of MCP Events interoperability with existing event-driven infrastructure.

Can a broker route MCP events without a service translating MCP webhooks at its front door? In both experiments, the same Python MCP server delivered incidents and subscription notices without that adapter.

The demos target the [CloudEvents webhook profile at `c1e2f40`](https://github.com/modelcontextprotocol/ext-events/blob/c1e2f40e78a563dd93718d19142abb224c6b127f/specification/beta/events/events.mdx#L667-L762). This is an opt-in [proposal](https://github.com/modelcontextprotocol/ext-events/pull/35), not an adopted MCP requirement. See [issue #33](https://github.com/modelcontextprotocol/ext-events/issues/33) for the motivation.

## Experimental findings

| Observed in these configurations | [Knative Eventing](knative/) | [Azure Event Grid Standard](azure-event-grid/) |
| --- | --- | --- |
| Default signed verification, no destination bearer | 401 at nginx, before the broker | 401 at the managed endpoint |
| Separate default JSON probes with a destination bearer | 400 at broker ingress | 400 at the managed endpoint |
| Proposed profile with destination authorization | Six POSTs through stock nginx, all 202 | Six direct POSTs, all 200 |
| Monitor route, filtered by incident type | 4 incident copies, no notices | 4 incident copies, no notices |
| MCP client route, filtered by source | 4 incident copies, gap and termination | 4 incident copies, gap and termination |
| Separate broker lock-expiry experiment | Not tested | One publish, two receives, processed once |

The four incident copies represent **two incidents**. A P1 incident matched two subscriptions: both copies kept the same event identity and different subscription IDs and cursors. A P3 incident was deliberately sent twice on one subscription: the client ignored the repeat. Both experiments checked downstream receipts independently of HTTP success.

On Azure, adding only the Entra bearer to an otherwise identical signed CloudEvent changed the response from 401 to 200. Adding authorization to the default MCP JSON still produced 400. Changing the incident format alone would not have been enough.

Both deployments used prior endpoint approval, not a live `OPTIONS` handshake. The profile removed the MCP-specific translation service, not the need to provision destination credentials, configure routing or handle subscription state. These are two broker integrations with one experimental sender, not independent SDK implementations or proof of universal compatibility.

Run `make` in either demo directory for help, or `make test` for offline checks. Neither command provisions infrastructure.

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
