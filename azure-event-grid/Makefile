PYTHON ?= python3
export PYTHONDONTWRITEBYTECODE := 1

.PHONY: demo status down test

demo status down:
	@$(PYTHON) -B demo.py $@

test:
	@$(PYTHON) -B -m unittest discover -s tests -v
