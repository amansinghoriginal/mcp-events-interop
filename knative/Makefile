SHELL := /bin/bash
PYTHON ?= python3
export PYTHONDONTWRITEBYTECODE := 1

.PHONY: help demo prepare present down status test

help:
	@echo 'Prerequisites: Python 3.9+, Docker, k3d, kubectl, curl and OpenSSL 3 or 4'
	@echo '  make test     Run host tests (no Docker required)'
	@echo '  make demo     Deploy a local cluster and run all checks'
	@echo '  make prepare  Stage fresh workloads before presenting'
	@echo '  make present  Run the walkthrough (deploys if needed)'
	@echo '  make status   Inspect the recorded cluster'
	@echo '  make down     Remove the recorded cluster and private state'

## Create/verify the owned local cluster, install Knative, run every path with assertions.
demo:
	@$(PYTHON) -B demo.py demo

## Stage fresh workloads before screen sharing; no demo events are sent yet.
prepare:
	@$(PYTHON) -B demo.py prepare

## Walk through the same checks, pausing between stages on an interactive terminal.
present:
	@$(PYTHON) -B demo.py present

## Ownership-checked teardown of this workspace's cluster and ./.work.
down:
	@$(PYTHON) -B demo.py down

## Verify ownership + kubeconfig only (no changes to the cluster).
status:
	@$(PYTHON) -B demo.py status

## Host-only fixture checks (no Docker, no cluster; one test uses a 127.0.0.1 ephemeral port).
test:
	@$(PYTHON) -B -m unittest discover -s tests -b -v
