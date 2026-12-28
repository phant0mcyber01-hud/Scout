.PHONY: install test lint typecheck run build

install:
	pip install -e ".[dev]"

test:
	pytest --cov=scout.core --cov-report=term-missing

lint:
	ruff check src tests

typecheck:
	mypy

run:
	scout serve --host 127.0.0.1 --port 8080

build:
	python scripts/build_exe.py
