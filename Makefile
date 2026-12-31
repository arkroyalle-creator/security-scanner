.PHONY: dev down logs seed migrate test lint typecheck redteam verify-ollama check lab-up lab-seed lab-benchmark lab-down

dev:
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f --tail=100

migrate:
	docker compose exec -T api alembic upgrade head

seed:
	docker compose exec -T api python -m app.scripts.seed_dev

test:
	docker compose exec -T api pytest -v
	docker compose exec -T worker-scanner pytest -v

redteam:
	docker compose exec -T api pytest -v tests/redteam
	docker compose exec -T worker-scanner pytest -v tests/redteam

verify-ollama:
	./infra/scripts/verify_ollama.sh

lint:
	docker compose exec -T api ruff check app alembic tests
	docker compose exec -T worker-scanner ruff check scanner_worker tests
	docker build --target builder -q -t secscan-web-builder ./apps/web && docker run --rm secscan-web-builder npm run lint

typecheck:
	docker compose exec -T api mypy --strict app
	docker compose exec -T worker-scanner mypy --strict scanner_worker
	docker build --target builder -q -t secscan-web-builder ./apps/web && docker run --rm secscan-web-builder npx tsc --noEmit

check: migrate lint typecheck test redteam
	@! grep -rn "sqlalchemy" apps/api/app/api/
	@! grep -rnE "\|safe|<img[^>]+src=[\"']http|url\([\"']?http" workers/scanner/scanner_worker/reporting/templates/
	@echo "All verification gates passed."

lab-up:
	docker compose -f docker-compose.yml -f docker-compose.lab.yml up -d

lab-seed:
	docker compose exec -T api python -m app.scripts.seed_dev --with-lab

lab-benchmark:
	python3 infra/scripts/benchmark_lab.py --hostname juice-shop

lab-down:
	docker compose -f docker-compose.yml -f docker-compose.lab.yml down
