PYTHON ?= python
VENV_DIR ?= .venv
CONFIG ?= config/agent_config.yaml

.PHONY: help setup demo demo-level1 ui eval corpus test clean

help:
	@echo "Incident Intelligence Agent (IIT Madras x FedEx SMART Center | Shaastra 2027)"
	@echo "  make setup        Install dependencies in editable mode"
	@echo "  make demo         Run full Level 1+2 demo across all 5 sandbox scenarios"
	@echo "  make demo-level1  Run Level 1 (Detection + Diagnosis only) on scenario_01"
	@echo "  make ui           Start the Incident Review Workbench Web UI (http://127.0.0.1:8080)"
	@echo "  make eval         Run the automated benchmark scorecard across the sample scenarios"
	@echo "  make corpus       Score all 74 labelled incidents"
	@echo "  make test         Run unit and integration tests via pytest"
	@echo "  make clean        Remove generated artifacts in outputs/ and caches"

setup:
	$(PYTHON) -m pip install -r requirements.txt
	$(PYTHON) -m pip install -e . --no-build-isolation --no-deps

demo:
	$(PYTHON) -m src.main --all-scenarios --level 2 --config $(CONFIG)

demo-level1:
	$(PYTHON) -m src.main --scenario sandbox_scenarios/scenario_01_schema_drift --level 1 --config $(CONFIG)

ui:
	$(PYTHON) -m src.main --serve --host 127.0.0.1 --port 8080 --config $(CONFIG)

eval:
	$(PYTHON) -m src.main --benchmark --config $(CONFIG)

corpus:
	$(PYTHON) -m src.main evaluate dev
	$(PYTHON) -m src.main evaluate holdout
	$(PYTHON) -m src.main evaluate formats
	$(PYTHON) -m src.main evaluate blind

test:
	$(PYTHON) -m pytest

clean:
	$(PYTHON) -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in pathlib.Path('outputs').glob('*') if p.name not in ('.gitkeep', '.state')]"
	$(PYTHON) -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in pathlib.Path('.').rglob('__pycache__')]"
