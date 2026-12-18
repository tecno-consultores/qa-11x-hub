# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Root Rule Zero Makefile for qa-11x-hub (FastAPI + PG17 RLS + Vue 3 + Bash CLI).

.PHONY: up down build-ui \
	qa-lint qa-lint-backend qa-lint-frontend qa-lint-bash \
	qa-unit qa-unit-backend qa-unit-frontend qa-unit-bash \
	qa-mutation \
	qa-orphans qa-migration qa-integration qa-bdd qa-e2e \
	qa-lab qa-lab-live publish-docker-dry publish-docker \
	qa-ci qa-all clean qa-clean

COMPOSE_QA ?= docker-compose.qa.yml
COMPOSE_LAB_LIVE ?= docker-compose.lab-live.yml
COMPOSE_APP ?= docker-compose.yml
PROJECT_DIR ?= $(CURDIR)
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
QA_OFFLINE ?= 0
COMPOSE_PARALLEL_LIMIT ?= 1
UV_SYNC_CMD = if [ -f uv.lock ]; then case $${QA_OFFLINE:-0} in 1|true) uv sync --frozen --all-extras -q --offline;; *) uv sync --frozen --all-extras -q;; esac; else uv sync --all-extras -q; fi
PNPM_INSTALL_CMD = if [ -f pnpm-lock.yaml ]; then case $${QA_OFFLINE:-0} in 1|true) if [ -f node_modules/.modules.yaml ]; then true; else pnpm install --frozen-lockfile --offline --silent; fi;; *) pnpm install --frozen-lockfile --prefer-offline --silent;; esac; else pnpm install --silent; fi
export QA_UID QA_GID QA_OFFLINE COMPOSE_PARALLEL_LIMIT

up:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_APP)" up -d --build --wait --wait-timeout 90

down:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_APP)" down --remove-orphans

qa-lint-backend:
	@echo "🔍 [11X] Backend lint (ruff C901<=5, format, mypy --strict, radon, bandit)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" qa-backend bash -euo pipefail -c '\
		$(UV_SYNC_CMD) && \
		uv run ruff check src/ tests/ && \
		uv run ruff format --check src/ tests/ && \
		uv run mypy --strict --cache-dir=/tmp/mypy src/ && \
		cc_out="$$(uv run radon cc --min B src/)" && test -z "$$cc_out" && \
		mi_out="$$(uv run radon mi --min B src/)" && test -z "$$mi_out" && \
		uv run bandit -c pyproject.toml -q -r src/'

qa-lint-frontend:
	@echo "🔍 [11X] Frontend lint (vue-tsc, Prettier, ESLint --max-warnings 0)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" qa-frontend bash -euo pipefail -c '\
		$(PNPM_INSTALL_CMD) && \
		pnpm run type-check && \
		pnpm run format:check && \
		pnpm run lint'

qa-lint-bash:
	@echo "🔍 [11X] Bash lint (ShellCheck -x, shfmt -i 2 -ci -d, QA-GIT-MODE-01)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-bash bash -euo pipefail -c '\
		test -x scripts/hub-ingest.sh && \
		test -x scripts/hub_ingest_client.py && \
		test -x scripts/publicar-docker-hub.sh && \
		shellcheck -s bash -x -S warning scripts/hub-ingest.sh scripts/publicar-docker-hub.sh && \
		shfmt -i 2 -ci -d scripts/hub-ingest.sh scripts/publicar-docker-hub.sh'

qa-orphans:
	@echo "🧩 [11X] Checking zero orphan .vue components and zero v-html..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-frontend node -e "const fs=require('fs'),p=require('path');const walk=d=>fs.existsSync(d)?fs.readdirSync(d,{withFileTypes:true}).flatMap(e=>e.isDirectory()?walk(p.join(d,e.name)):[p.join(d,e.name)]):[];const vues=walk('src').filter(f=>f.endsWith('.vue'));const vhtml=vues.filter(f=>/\bv-html\b/.test(fs.readFileSync(f,'utf8')));if(vhtml.length){console.error('Forbidden v-html:',vhtml);process.exit(1);}const tests=walk('src').filter(f=>/\.unit\.ts$$/.test(f));const body=tests.map(f=>fs.readFileSync(f,'utf8')).join('\n');const orphans=vues.filter(c=>{const b=p.basename(c,'.vue');return !new RegExp('\\\\b'+b+'\\\\b').test(body);});if(orphans.length){console.error('Orphan .vue components:',orphans);process.exit(1);}console.log('OK: 0 v-html, 0 orphan .vue components ('+vues.length+' checked)');"

qa-lint: qa-lint-backend qa-lint-frontend qa-lint-bash qa-orphans

qa-unit-backend:
	@echo "🧪 [11X] Backend unit tests (>= 95% lines & branches)..."
	@mkdir -p .agents/.cache/coverage
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" -e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/src qa-backend bash -euo pipefail -c '\
		$(UV_SYNC_CMD) && \
		uv run pytest -q --tb=short -m "not integration" --cov-report=xml:/tmp/backend-cov.xml --cov-report=term-missing:skip-covered'

qa-unit-frontend:
	@echo "🧪 [11X] Frontend unit tests (Vitest >= 95%)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" qa-frontend bash -euo pipefail -c '\
		$(PNPM_INSTALL_CMD) && \
		pnpm run test:coverage'

qa-unit-bash:
	@echo "🧪 [11X] Bash BATS + rootless kcov (>= 95% coverage)..."
	@mkdir -p .agents/.cache/coverage
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-bash bash -euo pipefail -c '\
		kcov_out="/tmp/kcov-out"; \
		rm -rf "$$kcov_out"; \
		printf "%s\n" \
			"if [[ \"\$${KCOV_BASH_XTRACEFD:-}\" =~ ^[0-9]+\$$ ]] && [ -p \"/proc/\$${BASHPID}/fd/\$${KCOV_BASH_XTRACEFD}\" ]; then" \
			"  PS4='\''kcov@\$$""{BASH_SOURCE}@\$$""{LINENO}@'\''" \
			"  BASH_XTRACEFD=\"\$${KCOV_BASH_XTRACEFD}\"" \
			"  set -x" \
			"fi" >/tmp/kcov-env.sh; \
		printf "#!/usr/bin/env bash\nexport -n BASH_XTRACEFD 2>/dev/null || unset BASH_XTRACEFD\nexport BASH_ENV=/tmp/kcov-env.sh\nexec bats \"\$$@\"\n" >/tmp/run-bats.sh; \
		chmod +x /tmp/run-bats.sh; \
		env -u KCOV_BASH_XTRACEFD -u BASH_XTRACEFD -u BASH_ENV kcov \
			--bash-dont-parse-binary-dir \
			--bash-parse-files-in-dir=/app/scripts \
			--include-path=/app/scripts/hub-ingest.sh,/app/scripts/publicar-docker-hub.sh \
			-l 80,95 "$$kcov_out" /tmp/run-bats.sh tests/bats >/tmp/bats-tap.log 2>/tmp/kcov-err.log; \
		cat /tmp/bats-tap.log; \
		python3 -c "import json, os, pathlib, re, sys; r=pathlib.Path(\"/tmp/kcov-out\"); jf=[p for p in sorted(r.rglob(\"coverage.json\")) if not p.parent.is_symlink()]; m=[p for p in jf if p.parent.name==\"kcov-merged\"] or jf; d=json.loads(m[0].read_text()); pct=float(d.get(\"percent_covered\", 0.0)); xf=[p for p in sorted(r.rglob(\"cobertura.xml\")) if not p.parent.is_symlink()]; mx=[p for p in xf if p.parent.name==\"kcov-merged\"] or xf; raw=mx[0].read_text(); san=re.sub(r\"<!DOCTYPE\\s+coverage\\s+[^\\s\\[\\]<>][^\\[\\]<>]*>\\r?\\n?\", \"\", raw, flags=re.I); out=pathlib.Path(\".agents/.cache/coverage/bash.xml\"); out.write_text(san); os.chmod(out, 0o600); print(f\"kcov coverage: {pct:.2f}% (min 95.0%)\"); sys.exit(0 if pct >= 95.0 else 1)"'

qa-unit: qa-unit-backend qa-unit-frontend qa-unit-bash

qa-mutation:
	@echo "👽 [11X] Backend mutation testing (mutmut on cosign/attestation/rbac, MSI >= 80%)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T --no-deps -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" qa-backend bash -euo pipefail -c '\
		$(UV_SYNC_CMD) && \
		site_pkgs="$$(uv run python -c "import sysconfig; print(sysconfig.get_path(\"purelib\"))")" && \
		work="/tmp/mutmut-work"; rm -rf "$$work" && mkdir -p "$$work"; \
		cp pyproject.toml "$$work/"; cp -r src tests "$$work/"; cd "$$work"; \
		PYTHONPATH="$${site_pkgs}:$${work}/src:$${work}/tests" mutmut run --max-children 4 || true; \
		res_file="/tmp/mutmut-results.txt"; \
		(mutmut results --all true >"$$res_file" 2>&1 || mutmut results >"$$res_file" 2>&1); \
		python3 -c "import sys; raw = sys.stdin.read(); keys = (\"killed\", \"survived\", \"timeout\", \"suspicious\", \"skipped\", \"not checked\", \"caught by type check\", \"no tests\"); alias = {\"not checked\": \"not_checked\", \"not_checked\": \"not_checked\", \"caught by type check\": \"killed\", \"no tests\": \"survived\"}; c = {\"killed\": 0, \"survived\": 0, \"timeout\": 0, \"suspicious\": 0, \"skipped\": 0, \"not_checked\": 0}; [c.__setitem__(alias.get(k, k), c[alias.get(k, k)] + 1) for ln in raw.splitlines() for k in (next((x for x in keys if ln.strip().lower().endswith(\": \" + x) or ln.strip().lower().endswith(\" \" + x)), None),) if k]; k, sv, sp, to = c[\"killed\"], c[\"survived\"], c[\"suspicious\"], c[\"timeout\"]; ev = k + sv + sp; ev <= 0 and sys.exit(\"0 evaluable mutants\"); msi = (k / ev) * 100.0; tag = \"PASS\" if msi >= 80.0 else \"FAIL\"; print(f\"[qa-mutation] {tag} MSI={msi:.2f}% (min=80.0% | killed={k}, survived={sv}, suspicious={sp}, timeout={to})\"); sys.exit(0 if msi >= 80.0 else 1)" <"$$res_file"'
	@echo "✅ [11X] Backend mutation gate >= 80% MSI certified."

qa-migration:
	@echo "🗄️ [11X] Verifying Alembic <-> ORM parity against live PostgreSQL 17..."
	@bash -c 'set -euo pipefail; \
		trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f \"$(COMPOSE_QA)\" down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" up -d --wait --wait-timeout 60 postgres && \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" qa-backend bash -euo pipefail -c "\
			$(UV_SYNC_CMD) && \
			DATABASE_URL=\"\$$MIGRATION_DATABASE_URL\" uv run alembic upgrade head && \
			DATABASE_URL=\"\$$MIGRATION_DATABASE_URL\" uv run alembic check"'

qa-integration:
	@echo "🔗 [11X] Live PG17 RLS/WORM/Vault/Idempotency integration tests + Alembic parity..."
	@bash -c 'set -euo pipefail; \
		trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f \"$(COMPOSE_QA)\" down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" up -d --wait --wait-timeout 60 postgres keydb && \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" -e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/src qa-backend bash -euo pipefail -c "\
			$(UV_SYNC_CMD) && \
			DATABASE_URL=\"\$$MIGRATION_DATABASE_URL\" uv run alembic upgrade head && \
			DATABASE_URL=\"\$$MIGRATION_DATABASE_URL\" uv run alembic check && \
			uv run pytest -q --tb=short --no-cov -m integration"'

qa-bdd:
	@echo "📚 [11X] Karate Labs BDD HTTP/OSHP/RBAC/Idempotency contracts..."
	@mkdir -p "$(PROJECT_DIR)/target/karate-reports"
	@bash -c 'set -euo pipefail; \
		trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f \"$(COMPOSE_QA)\" down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" up -d --wait --wait-timeout 90 postgres keydb api && \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" karatelabs sh -c "rm -rf /app/target/karate-reports/* 2>/dev/null || true; case \"\$${QA_OFFLINE:-0}\" in 1|true) exec mvn -B -o test;; *) exec mvn -B test;; esac"'

build-ui:
	@echo "🏗️ [11X] Building Vue 3 production bundle in ephemeral Docker..."
	@mkdir -p "$(PROJECT_DIR)/frontend/dist"
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" qa-frontend bash -euo pipefail -c '\
		$(PNPM_INSTALL_CMD) && pnpm --silent run build'

qa-e2e: build-ui
	@echo "🎭 [11X] Playwright Screenplay + @axe-core/playwright WCAG 2.1 AA (dark & light)..."
	@mkdir -p "$(PROJECT_DIR)/playwright-report"
	@bash -c 'set -euo pipefail; \
		trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f \"$(COMPOSE_QA)\" down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" up -d --wait --wait-timeout 90 postgres keydb api ui-prod && \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e HUB_API_TOKEN=fake-hub-owner-token-11x-qa qa-backend python3 -c "import hashlib, json, urllib.request; \
			base=\"http://api:8000\"; hdr={\"Authorization\":\"Bearer fake-hub-owner-token-11x-qa\",\"Content-Type\":\"application/json\",\"Idempotency-Key\":\"e2e-seed-repo-0001\"}; \
			req=urllib.request.Request(base+\"/api/v1/repositories\", data=json.dumps({\"slug\":\"tecno-consultores/qa-11x-hub\",\"display_name\":\"QA-11X Hub\",\"declared_tier\":\"enterprise\",\"qa11x_version\":\"3.23.1\"}).encode(), headers=hdr, method=\"POST\"); \
			urllib.request.urlopen(req, timeout=10).read(); \
			core={\"schema_version\":1,\"generated_at_utc\":\"2026-12-13T12:00:00Z\",\"git_head_sha\":\"a\"*40,\"git_tree_sha\":\"b\"*40,\"worktree_clean\":True,\"manifest_sha256\":None,\"verdict\":\"APTO PARA MERGE\",\"risk_level\":\"BAJO\",\"changed_files\":[\"backend/src/qa_hub/main.py\"],\"ast_dependents\":[],\"qa_evidence_stages\":[\"lint\",\"unit\"],\"release_gate\":{\"decision\":\"GO\",\"scope\":\"full\"},\"diff_coverage\":{\"status\":\"PASS\",\"line_coverage_pct\":98.5,\"branch_coverage_pct\":96.2},\"breaker_health\":{\"blocked\":False,\"max_streak\":0,\"total_oscillations\":0},\"blocking_reasons\":[]}; \
			canon=json.dumps(core, sort_keys=True, separators=(\",\",\":\"), ensure_ascii=False); \
			att={**core, \"attestation_sha256\": hashlib.sha256(canon.encode()).hexdigest()}; \
			hdr2={\"Authorization\":\"Bearer fake-hub-ingestor-token-11x-qa\",\"Content-Type\":\"application/json\",\"Idempotency-Key\":\"e2e-seed-att-0001\"}; \
			req2=urllib.request.Request(base+\"/api/v1/ingest/attestation\", data=json.dumps({\"repo_slug\":\"tecno-consultores/qa-11x-hub\",\"attestation\":att}).encode(), headers=hdr2, method=\"POST\"); \
			urllib.request.urlopen(req2, timeout=10).read()" && \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e HOME=/tmp -e QA_OFFLINE="$(QA_OFFLINE)" ui-e2e bash -c "if [ -x ./node_modules/.bin/playwright ]; then ./node_modules/.bin/playwright test; else pnpm exec playwright test; fi"'

qa-lab:
	@echo "🔬 [11X] Embedded offline laboratory (<60s, --network none, Zero-Footprint)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-lab bash -euo pipefail -c '\
		uv sync --frozen --no-dev --no-install-project --offline -q && \
		/tmp/qa-venv/bin/python /workspace/tests/lab/verify_lab.py'

qa-lab-live:
	@echo "🔬 [11X] Isolated live Compose lab (QA_OFFLINE=1, internal:true, PG17 RLS/WORM/KeyDB)..."
	@bash -c 'set -euo pipefail; \
		trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f \"$(COMPOSE_QA)\" -f \"$(COMPOSE_LAB_LIVE)\" down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		QA_OFFLINE=1 docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" -f "$(COMPOSE_LAB_LIVE)" up -d --wait --wait-timeout 60 postgres keydb && \
		QA_OFFLINE=1 docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" -f "$(COMPOSE_LAB_LIVE)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE=1 -e PYTHONPATH=/app/src qa-backend bash -euo pipefail -c "\
			uv sync --frozen --all-extras --offline -q && \
			DATABASE_URL=\"\$$MIGRATION_DATABASE_URL\" uv run alembic upgrade head && \
			DATABASE_URL=\"\$$MIGRATION_DATABASE_URL\" uv run alembic check && \
			uv run python /tests-lab/verify_lab_live.py"'

publish-docker-dry:
	@echo "🐳 [11X] Local multi-arch Docker Hub dry-run validation (QA-GIT-GATE-01, zero push)..."
	@./scripts/publicar-docker-hub.sh --dry-run

publish-docker:
	@echo "🐳 [11X] Local multi-arch Docker Hub release push (manual operator action, QA-GIT-GATE-01)..."
	@./scripts/publicar-docker-hub.sh --push

qa-ci: qa-lint qa-unit qa-integration

qa-all: qa-lint qa-unit qa-integration qa-bdd qa-e2e
	@echo "✅ [11X] Full serialized QA-11X Hub verification suite PASSED."

clean:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" -f "$(COMPOSE_LAB_LIVE)" down --remove-orphans >/dev/null 2>&1 || true
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_QA)" down --remove-orphans >/dev/null 2>&1 || true
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_APP)" down --remove-orphans >/dev/null 2>&1 || true
	@rm -rf backend/.pytest_cache backend/.mypy_cache backend/.ruff_cache backend/.coverage frontend/.vite frontend/.eslintcache .pytest_cache .mypy_cache .ruff_cache

qa-clean: clean
