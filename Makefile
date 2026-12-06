# Raccourcis de l'environnement de test SecureMail
COMPOSE = docker compose --project-directory deploy -f deploy/docker-compose.yml
URL ?= http://localhost:8080

.PHONY: help up down ps logs test sast secrets sca gate dast load attack dashboards

help:            ## Afficher cette aide
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

up:              ## Démarrer l'application et la plateforme de supervision
	$(COMPOSE) up -d --build --wait

down:            ## Arrêter l'environnement (les volumes sont conservés)
	$(COMPOSE) down

ps:              ## État des services
	$(COMPOSE) ps

logs:            ## Logs du Webmail
	$(COMPOSE) logs -f webmail

test:            ## Tests automatisés du Webmail
	cd webmail && npm ci && npm test

secrets:         ## Détection de secrets (Gitleaks)
	mkdir -p reports && gitleaks dir . --config security/gitleaks.toml --report-format json --report-path reports/gitleaks.json --exit-code 0 --verbose

sast:            ## Analyse statique (Semgrep) + tests des règles
	mkdir -p reports && semgrep --test security/semgrep/ --metrics=off
	semgrep scan --config security/semgrep/webmail-rules.yml --metrics=off --json --output reports/semgrep.json webmail/

sca:             ## Analyse des dépendances (npm audit)
	mkdir -p reports && cd webmail && (npm audit --omit=dev --json > ../reports/npm-audit.json || true)

gate: secrets sast sca  ## Appliquer la politique de sécurité (étape build)
	cd webmail && (npm test && echo 0 || echo 1) > ../reports/tests.status
	python3 security/gate.py --stage build --reports reports

dast:            ## Scan DAST OWASP ZAP authentifié + politique
	TARGET_URL=$(URL) REPORT_DIR=reports security/zap/run-dast.sh
	python3 security/gate.py --stage dast --reports reports

load:            ## Test de charge k6 (métriques envoyées à Prometheus)
	BASE_URL=$(URL) K6_PROMETHEUS_RW_SERVER_URL=http://localhost:9090/api/v1/write K6_PROMETHEUS_RW_TREND_STATS="p(95),p(99),avg" \
	  k6 run -o experimental-prometheus-rw loadtest/webmail-load.js

attack:          ## Simuler une attaque par force brute (déclenche BruteForceSuspected)
	scripts/simulate-bruteforce.sh $(URL) 90

dashboards:      ## Régénérer les tableaux de bord Grafana
	python3 scripts/generate_dashboards.py
