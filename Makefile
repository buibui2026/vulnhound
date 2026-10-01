.PHONY: lab-up lab-down lab-logs check test dryrun markers replay panel-dev panel-build panel-test

lab-up:
	docker compose -f lab/docker-compose.yml up -d
	@until curl -sf http://localhost:8080/login.php >/dev/null; do sleep 1; done
	@bash lab/init-db.sh && echo "DVWA ready"

lab-down:
	docker compose -f lab/docker-compose.yml down

lab-logs:
	docker compose -f lab/docker-compose.yml logs -f dvwa

check:
	uv run ruff check . && uv run pyright && uv run lint-imports

test:
	uv run pytest

dryrun:
	bash scripts/merge-dryrun.sh

markers:
	bash scripts/check-markers.sh

replay:
	bash scripts/replay-parallel.sh

# ===== Web 面板（frontend/ · Vue3 + TS + Vite） =====

panel-dev:
	cd frontend && npm run dev

panel-build:
	cd frontend && npm run build

panel-test:
	cd frontend && npm run test
