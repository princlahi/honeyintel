# honeyintel developer shortcuts (Linux/macOS; on Windows use scripts/demo.ps1 or the commands directly).
PYTHON ?= python3
VENV   ?= .venv
BIN    := $(VENV)/bin
HI     := $(BIN)/honeyintel

.PHONY: help install test lint format lock demo sensors ingest detect report iocs dashboard docker-build up down logs clean

help:  ## show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

$(BIN)/activate:
	$(PYTHON) -m venv $(VENV)
	$(BIN)/pip install --upgrade pip

install: $(BIN)/activate  ## create .venv and install honeyintel with all extras + dev tools
	$(BIN)/pip install -e ".[dev]"

test:  ## run the test suite with the 80% coverage gate
	$(BIN)/pytest --cov --cov-report=term-missing --cov-fail-under=80

lint:  ## ruff lint + format check + shellcheck + hadolint
	$(BIN)/ruff check src tests
	$(BIN)/ruff format --check src tests
	$(BIN)/shellcheck deploy/scripts/*.sh scripts/demo.sh
	$(BIN)/hadolint docker/Dockerfile.sensors docker/Dockerfile.analysis

lock:  ## regenerate the hash-locked requirements used by the Docker images (after changing pins)
	$(BIN)/uv pip compile pyproject.toml --extra sensors --universal --python-version 3.12 --generate-hashes --no-header -o requirements/sensors.lock
	$(BIN)/uv pip compile pyproject.toml --extra dashboard --universal --python-version 3.12 --generate-hashes --no-header -o requirements/analysis.lock

format:  ## auto-format
	$(BIN)/ruff format src tests
	$(BIN)/ruff check --fix src tests

demo: install  ## local live demo: sensors on 127.0.0.1 + analysis loop + dashboard
	$(HI) demo

sensors:  ## run the sensors with ./honeyintel.yaml (or defaults)
	$(HI) sensors start

ingest:  ## load logs into SQLite
	$(HI) ingest

detect:  ## rules + ML + indicators
	$(HI) detect

report:  ## 7-day HTML + Markdown report (internal and anonymised)
	$(HI) report --days 7
	$(HI) report --days 7 --anonymize

iocs:  ## export indicators as CSV and STIX 2.1
	$(HI) iocs --format csv --out data/reports/iocs.csv
	$(HI) iocs --format stix --out data/reports/iocs.stix.json

dashboard:  ## Streamlit dashboard on 127.0.0.1:8501
	$(HI) dashboard

docker-build:  ## build both images
	docker compose build

up:  ## start the stack (read deploy/DEPLOYMENT.md first!)
	docker compose up -d --build

down:  ## stop the stack (keeps data volumes)
	docker compose down

logs:  ## follow sensor logs
	docker compose logs -f sensors

clean:  ## remove caches and the local demo data
	rm -rf .pytest_cache .ruff_cache .coverage coverage.xml htmlcov data/demo
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
