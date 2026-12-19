PYTHON ?= python3
export PYTHONDONTWRITEBYTECODE := 1

.PHONY: help demo status down test

help:
	@echo 'Prerequisites: Python 3.9+, OpenSSL 3 or 4, Azure CLI with Bicep, az login'
	@echo '  make test    Run offline tests (no Azure access)'
	@echo '  make demo    Create BILLABLE Event Grid resources, run the demo, then remove them'
	@echo '  make status  Check the recorded trial'
	@echo '  make down    Retry cleanup of the recorded trial'
	@echo 'See README.md for permissions, subscription selection and pricing.'

demo status down:
	@$(PYTHON) -B demo.py $@

test:
	@$(PYTHON) -B -m unittest discover -s tests -v
