.PHONY: test lint typecheck imports check

test:
	uv run pytest -v

lint:
	uv run ruff check .

typecheck:
	uv run pyright

imports:
	uv run lint-imports

check: test lint typecheck imports
