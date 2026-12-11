# SecureMail — sécurisation et supervision automatisées d'une application Web

Plateforme intégrée qui automatise la **sécurité** et la **supervision** d'une application Web
(un webmail) tout au long de son cycle de vie. D'un côté, une chaîne CI/CD DevSecOps vérifie
le code à chaque modification et bloque le déploiement en cas de faille ; de l'autre, une
plateforme d'observabilité surveille l'application en production et alerte automatiquement
en cas d'incident.

Projet réalisé dans le cadre des modules *Application Security* et *Monitoring de l'expérience
et supervision des performances*.

## Architecture

![Architecture de la plateforme](docs/architecture-flow.png)

L'application expose ses **métriques**, ses **logs** et ses **traces**. Prometheus collecte les
métriques, Promtail achemine les logs vers Loki, et les traces partent vers Jaeger. Grafana
visualise l'ensemble. Lorsqu'une règle est dépassée (panne, lenteur, trop d'échecs de
connexion), Prometheus déclenche une alerte routée par Alertmanager jusqu'au service
*notifier*, qui prévient l'équipe sécurité par e-mail. En parallèle, la chaîne CI/CD analyse
le code à chaque commit et refuse tout déploiement contenant une vulnérabilité critique.

Détails complets : [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Fonctionnalités

- **Sécurité du code (DevSecOps)** : détection de secrets (Gitleaks), analyse statique SAST
  (Semgrep, 13 règles), analyse des dépendances SCA (npm audit + SBOM), tests automatisés,
  et une **politique de blocage** qui refuse le déploiement en cas de faille critique/haute.
- **Analyse dynamique (DAST)** : scan de l'application déployée avec OWASP ZAP.
- **Test de performance** : montée en charge avec k6 et seuils de qualité (SLO).
- **Observabilité** : métriques (Prometheus), logs (Loki), traces (Jaeger), le tout dans
  Grafana avec trois tableaux de bord (Performance, Sécurité, Disponibilité).
- **Alerting** : règles Prometheus → Alertmanager → notifications e-mail (et Slack/Discord).

## Stack technique

| Domaine | Outils |
|---|---|
| Application | Node.js, Express, SQLite |
| CI/CD | GitHub Actions (et Gitea Actions) |
| Sécurité | Gitleaks, Semgrep, npm audit / CycloneDX, OWASP ZAP |
| Supervision | Prometheus, Grafana, Loki, Promtail, Jaeger, Alertmanager, Blackbox, cAdvisor |
| Charge | k6 |
| Conteneurisation | Docker, Docker Compose |

## Démarrage rapide

Prérequis : Docker Desktop (avec Docker Compose) démarré, et la virtualisation activée.

```bash
cd deploy
cp .env.example .env     # puis renseigner les secrets : openssl rand -hex 32
docker compose up -d --build
```

Après une minute, les interfaces sont accessibles :

| Service | Adresse | Accès |
|---|---|---|
| Webmail | http://localhost:8080 | `alice@securemail.local` / `Alice#2026` |
| Grafana | http://localhost:3000 | `admin` / mot de passe du `.env` |
| Prometheus | http://localhost:9090 | — |
| Jaeger | http://localhost:16686 | — |

Scénarios de démonstration :

```bash
bash scripts/simulate-bruteforce.sh      # simule une attaque -> alerte + e-mail
cd deploy && docker compose stop webmail # simule une panne -> alerte WebmailDown
docker compose start webmail             # rétablissement -> alerte résolue
```

Sous Windows, lancer les scripts `.sh` avec Git Bash.

## Chaîne CI/CD

Le workflow [`.github/workflows/devsecops.yml`](.github/workflows/devsecops.yml) s'exécute à
chaque *push* et chaque *Pull Request*. Il enchaîne : secret scanning → SAST → SCA → tests →
**security gate** (décision de blocage) → déploiement → DAST → test de charge. Si le gate
décide *BLOCK*, le déploiement n'a pas lieu. Détails : [`docs/pipeline.md`](docs/pipeline.md).

## Structure du dépôt

```
webmail/        application Node.js/Express/SQLite + tests
security/       règles Semgrep, config Gitleaks, scan ZAP, policy.yml, gate.py
.github/        chaîne CI/CD (devsecops.yml)
deploy/         docker-compose.yml (application + supervision)
monitoring/     Prometheus, Alertmanager, Loki, Grafana (tableaux de bord)
notifier/       service de notifications (alertes -> e-mail)
loadtest/       test de charge k6
scripts/        génération des dashboards, simulation d'attaque
docs/           architecture, pipeline, supervision, scénario de validation, runbook
```

## Captures d'écran — preuves de fonctionnement

### Application et supervision

| | |
|---|---|
| ![Webmail](docs/screenshots/01-webmail.png) | **Webmail** — boîte de réception de l'application instrumentée. |
| ![Dashboards Grafana](docs/screenshots/02-grafana-dashboards.png) | **Grafana** — les trois tableaux de bord : Performance, Sécurité, Disponibilité. |

### Détection d'un incident de disponibilité

| | |
|---|---|
| ![Service disponible](docs/screenshots/03-disponibilite-nominal.png) | **État nominal** — service DISPONIBLE, disponibilité 99,65 %, 0 alerte active. |
| ![Service indisponible](docs/screenshots/04-disponibilite-incident.png) | **Incident** — le webmail arrêté : état INDISPONIBLE, temps de réponse 5 s, 2 alertes actives. |

### Détection d'une attaque par force brute

| | |
|---|---|
| ![Simulation d'attaque](docs/screenshots/05-attaque-bruteforce.png) | **Attaque simulée** — 170 tentatives de connexion échouées (HTTP 401). |
| ![Alerte Alertmanager](docs/screenshots/06-alertmanager-bruteforce.png) | **Alertmanager** — alerte `BruteForceSuspected` (critical) déclenchée. |
| ![Notifications envoyées](docs/screenshots/07-notifier-emails.png) | **Notifier** — l'alerte convertie en e-mail vers la boîte SecOps. |

Toutes les captures sont dans [`docs/screenshots/`](docs/screenshots/).

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — architecture et flux de données
- [`docs/pipeline.md`](docs/pipeline.md) — la chaîne CI/CD en détail
- [`docs/supervision.md`](docs/supervision.md) — métriques, logs, traces, alertes
- [`docs/scenario-validation.md`](docs/scenario-validation.md) — scénario de validation et résultats
- [`docs/runbook.md`](docs/runbook.md) — réponse aux alertes
