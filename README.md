# SecureMail — sécurisation et supervision d'un webmail

Projet réalisé dans le cadre des modules *Application Security* et *Monitoring de
l'expérience et supervision des performances*.

L'idée de départ : prendre une petite application web (un webmail que j'ai codé),
et monter autour tout ce qu'il faut pour la sécuriser et la surveiller
automatiquement. D'un côté une chaîne CI/CD qui vérifie le code à chaque
modification et bloque le déploiement s'il y a une faille. De l'autre une
plateforme de monitoring qui observe l'application en fonctionnement et prévient
quand quelque chose ne va pas (panne, lenteur, tentative d'intrusion).

Si tu découvres le projet, commence par [`ARCHITECTURE.md`](ARCHITECTURE.md) : il
explique comment tout s'emboîte.

## Prérequis

- Docker Desktop (avec Docker Compose), démarré
- Environ 4 Go de RAM libres
- Git

Tout tourne en conteneurs, donc pas besoin d'installer Node, Prometheus ou Grafana
sur la machine.

## Installation

```bash
cd deploy
cp .env.example .env
```

Ensuite il faut remplir le `.env` avec des vraies valeurs (les secrets ne sont pas
dans le dépôt, c'est fait exprès). Pour générer un secret :

```bash
openssl rand -hex 32
```

Puis on démarre tout :

```bash
docker compose up -d --build
```

La première fois, la construction des images prend quelques minutes. Après, on
attend environ une minute que les services finissent de démarrer.

## Utilisation

Une fois démarré, les interfaces sont accessibles ici :

| Service | Adresse | Connexion |
|---|---|---|
| Webmail | http://localhost:8080 | `alice@securemail.local` / `Alice#2026` |
| Grafana | http://localhost:3000 | `admin` / le mot de passe du `.env` |
| Prometheus | http://localhost:9090 | — |
| Jaeger (traces) | http://localhost:16686 | — |

Pour voir le monitoring réagir, il y a deux scripts de démonstration :

```bash
# simuler une attaque par force brute -> déclenche une alerte + un e-mail
bash scripts/simulate-bruteforce.sh

# simuler une panne
cd deploy
docker compose stop webmail      # Grafana passe le service en "indisponible"
docker compose start webmail     # le service revient, l'alerte se résout
```

Sous Windows, les scripts `.sh` se lancent avec Git Bash ou WSL. Le raccourci
`make attack` fait la même chose si `make` est disponible.

Pour arrêter : `docker compose down` depuis le dossier `deploy` (avec `-v` pour
effacer aussi les données stockées).

## La pipeline CI/CD

Le fichier `.github/workflows/devsecops.yml` décrit la chaîne. Elle est écrite pour
GitHub Actions ; je l'ai aussi fait tourner sur un Gitea local pendant les tests,
c'est la même syntaxe. À chaque push, elle enchaîne :

- recherche de secrets (Gitleaks)
- analyse statique du code (Semgrep)
- vérification des dépendances (npm audit)
- tests automatisés
- une politique de blocage qui décide si on déploie ou pas
- puis, si c'est bon : déploiement, scan OWASP ZAP, test de charge k6

Le détail est dans [`docs/pipeline.md`](docs/pipeline.md).

## Structure du dépôt

```
webmail/        l'application (Node.js / Express / SQLite) + ses tests
security/       règles Semgrep, config Gitleaks, scan ZAP, politique + security gate
.github/        la pipeline CI/CD
deploy/         docker-compose.yml : l'app + toute la supervision
monitoring/     Prometheus, Alertmanager, Loki, Grafana (dashboards versionnés)
notifier/       petit service qui transforme les alertes en e-mails
loadtest/       le script de test de charge k6
scripts/        génération des dashboards, simulation d'attaque
docs/           architecture, pipeline, supervision, scénario de validation
```

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — comment tout communique, avec un schéma
- [`docs/pipeline.md`](docs/pipeline.md) — le détail de la CI/CD
- [`docs/supervision.md`](docs/supervision.md) — métriques, logs, traces, alertes
- [`docs/scenario-validation.md`](docs/scenario-validation.md) — le scénario de test complet et les résultats
- [`docs/runbook.md`](docs/runbook.md) — quoi faire quand une alerte se déclenche
