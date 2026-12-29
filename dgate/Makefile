PY ?= $(if $(wildcard ../.venv/bin/python),../.venv/bin/python,python3)

.PHONY: test

test:
	$(PY) -m pytest -q
