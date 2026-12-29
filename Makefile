PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.PHONY: test check-models

test:
	$(PYTHON) -m pytest -q

check-models:
	$(PYTHON) scripts/check_models.py
