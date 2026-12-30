PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
ARGS ?=

.PHONY: setup test check-models

setup:
	./setup.sh $(ARGS)

test:
	$(PYTHON) -m pytest -q

check-models:
	$(PYTHON) scripts/check_models.py
