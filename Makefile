.PHONY: setup test lint run serve benchmark load-test docker-up clean

PYTHON := .venv/bin/python
PYTEST := .venv/bin/pytest
RUFF := .venv/bin/ruff
ALEMBIC := .venv/bin/alembic
UVICORN := .venv/bin/uvicorn

setup:
	@if [ ! -d .venv ]; then uv venv --python python3.12 .venv; fi
	@uv pip install --python $(PYTHON) -r requirements.lock

migrate:
	@PYTHONPATH=src $(ALEMBIC) upgrade head

test:
	@PYTHONPATH=src $(PYTEST) -q

lint:
	@$(RUFF) check src tests scripts

seed:
	@PYTHONPATH=src $(PYTHON) scripts/seed_demo.py

benchmark:
	@PYTHONPATH=src $(PYTHON) scripts/run_benchmark.py

load-test:
	@PYTHONPATH=src $(PYTHON) scripts/run_load_test.py --requests 500 --concurrency 8

# One-command end-to-end build, migrate, test, seed, and empirical evaluation (< 3 min)
run: setup migrate test seed benchmark load-test
	@echo ""
	@echo "VoxGuard end-to-end verification completed successfully."
	@echo "Start the live Safety Operations Dashboard & API with: make serve"

serve: setup migrate seed
	@PYTHONPATH=src $(UVICORN) voxguard.main:app --host 0.0.0.0 --port 8000

docker-up:
	docker compose up --build

clean:
	rm -f voxguard.db voxguard.db-wal voxguard.db-shm
	rm -rf .pytest_cache .ruff_cache .hypothesis
