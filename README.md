# MCP Events interoperability

Practical demonstrations of MCP Events interoperability with existing event-driven infrastructure.

## Knative Eventing

Can an existing broker route incidents to a monitoring service and an MCP client without an MCP-specific adapter?

The [Knative demo](knative/) compares the default MCP webhook with and without an adapter, then removes the adapter and sends structured CloudEvents through the same HTTPS gateway to the same Knative Broker. It shows what the broker accepts and what each consumer actually receives.

The opt-in CloudEvents delivery profile is a [proposal](https://github.com/modelcontextprotocol/ext-events/pull/35), not part of the published MCP Events specification. See [issue #33](https://github.com/modelcontextprotocol/ext-events/issues/33) for the motivation.

### Run locally

With Docker running and the [prerequisites](knative/README.md#run-it) installed:

```sh
cd knative
make prepare
make present
make down
```

Press Enter between stages. For an unattended run with full diagnostics, use `make demo` instead of `make prepare` and `make present`.
