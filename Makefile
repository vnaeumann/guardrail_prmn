PYTHON ?= .venv/bin/python
IMAGE ?= guardrail-proxy:local
PORT ?= 8787

.PHONY: test v1-test v2-test v3-test v4-test v45-test v475-test v51-test dgate-test v2-check v3-check v4-check v2-build v2-run v2-scan

test: dgate-test

v1-test:
	cd archive/v1 && ../$(PYTHON) -m pytest

v2-test:
	cd archive/v2 && ../$(PYTHON) -m pytest

v3-test:
	cd archive/v3 && ../$(PYTHON) -m pytest

v4-test:
	cd archive/v4 && ../$(PYTHON) -m pytest

v45-test:
	cd archive/v4.5 && ../$(PYTHON) -m pytest

v475-test:
	cd archive/v4.75 && ../$(PYTHON) -m pytest

v51-test:
	cd archive/v5.1 && $(MAKE) test

dgate-test:
	cd dgate && $(MAKE) test

v2-check:
	cd archive/v2 && ../$(PYTHON) -m datagen.validate --quiet

v3-check:
	cd archive/v3 && ../$(PYTHON) -m datagen.validate --quiet

v4-check:
	cd archive/v4 && ../$(PYTHON) -m pytest && ../$(PYTHON) -m crawl scan . --out policy/allowlist.proposals.yaml --report /tmp/crawl-report.json

v2-build:
	cd archive/v2 && docker build -t $(IMAGE) .

v2-run:
	cd archive/v2 && docker compose up --build

v2-scan:
	curl -sS http://127.0.0.1:$(PORT)/v1/scan \
		-H 'content-type: application/json' \
		-d '{"text":"Aadhaar 487847348912","scan_point":"inbound"}'
