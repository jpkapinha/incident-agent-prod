UV ?= uv
ifneq ($(wildcard .venv/bin/python),)
PYTHON ?= .venv/bin/python
else
PYTHON ?= python3
endif
PIP ?= $(PYTHON) -m pip

.PHONY: install test eval lint format demo-ep1 serve bench-injection

install:
	@if command -v $(UV) >/dev/null 2>&1; then \
		$(UV) venv --allow-existing .venv; \
		$(UV) pip install -e ".[dev]"; \
	else \
		$(PYTHON) -m venv .venv; \
		.venv/bin/pip install -e ".[dev]"; \
	fi

test:
	$(PYTHON) -m pytest

eval:
	$(PYTHON) evals/run_evals.py

lint:
	$(PYTHON) -m ruff check src tests evals examples
	$(PYTHON) -m ruff format --check src tests evals examples
	$(PYTHON) -m mypy src evals examples tests

format:
	$(PYTHON) -m ruff check --fix src tests evals examples
	$(PYTHON) -m ruff format src tests evals examples

demo-ep1:
	$(PYTHON) examples/episode_01_vibe_vs_prod.py

# Opt-in, not part of CI. Calls a paid API; needs INCIDENT_AGENT_LLM_PROVIDER and the provider key.
bench-injection:
	$(PYTHON) evals/real_model_injection.py --runs $(or $(RUNS),5)

serve:
	INCIDENT_AGENT_DEMO_MODE=true $(PYTHON) -m uvicorn incident_agent.api.app:app --host 0.0.0.0 --port 8080
