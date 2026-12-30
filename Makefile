PYTHON ?= .venv/bin/python

.PHONY: install keys stores stores-local local-mongo local-redis run web test test-web lint

install:  ## the Python and web packages
	python3 -m venv .venv
	$(PYTHON) -m pip install -r requirements-test.txt
	cd web && npm ci

keys:  ## prints new keys for .env
	@$(PYTHON) -c "from secrets import token_urlsafe as t; from cryptography.fernet import Fernet; \
	print('AUTH_JWT_SECRET=' + t(48)); print('AUTH_HASH_SECRET=' + t(48)); \
	print('AUTH_ENCRYPTION_KEYS=' + Fernet.generate_key().decode())"

stores:  ## MongoDB and Redis for local development
	docker compose up -d

stores-local:  ## the same without Docker, until Ctrl+C. Needs mongod and redis-server on this computer
	@for program in mongod redis-server; do command -v $$program >/dev/null || \
	{ echo "$$program isn't installed. See 'Without Docker' in README.md"; exit 1; }; done
	@$(MAKE) --no-print-directory -j2 local-mongo local-redis

local-mongo:
	mkdir -p .data/mongo
	mongod --bind_ip 127.0.0.1 --port 27017 --dbpath .data/mongo --logpath .data/mongod.log

local-redis:  ## uses the Redis that is already running, if there is one
	redis-cli ping 2>/dev/null || redis-server --bind 127.0.0.1 --port 6379 --save ""

run:  ## the API on http://localhost:8000
	$(PYTHON) -m uvicorn main:app --reload --reload-dir api --no-proxy-headers

web:  ## the page on http://localhost:5173
	cd web && npm run dev

test:  ## nothing real is used: no database, no messages
	$(PYTHON) -m pytest

test-web:
	cd web && npm run typecheck && npm test

lint:
	$(PYTHON) -m ruff check .
