# Architecture et fonctionnement du projet

![Schéma d'architecture — de l'attaque simulée jusqu'à l'alerte e-mail](docs/architecture-flow.png)

Ce document explique, pour quelqu'un qui découvre le dépôt, comment le projet est
construit et comment les pièces communiquent entre elles — de l'attaque simulée
jusqu'au tableau de bord et à la notification.

## En une phrase

Une application Webmail volontairement simple sert de cible. Autour d'elle, une
chaîne CI/CD vérifie la sécurité du code à chaque commit, et une plateforme de
supervision (métriques, logs, traces, tableaux de bord, alertes) observe
l'application une fois déployée et réagit aux incidents.

## Le déroulement, étape par étape

1. **On écrit ou on modifie du code** et on le pousse dans le dépôt Git.
2. **La pipeline CI/CD se lance toute seule.** Elle cherche des secrets (Gitleaks),
   analyse le code (Semgrep), vérifie les dépendances (npm audit) et exécute les
   tests. Un « security gate » applique ensuite une politique : s'il y a une
   vulnérabilité critique ou haute, il bloque et le déploiement n'a pas lieu.
3. **Si tout est au vert, l'application est déployée** dans l'environnement de test
   avec Docker Compose.
4. **Un scan dynamique (OWASP ZAP)** attaque l'application déployée comme le ferait
   un outil de pentest, puis la politique de sécurité est appliquée une seconde fois.
5. **Un test de charge (k6)** envoie 150 utilisateurs virtuels pour mesurer les
   performances sous pression.
6. **Pendant tout ce temps, la supervision tourne.** Prometheus collecte les
   mesures, Loki les journaux, Jaeger les traces. Grafana les affiche. Quand une
   valeur dépasse un seuil (service injoignable, latence trop haute, trop d'échecs
   de connexion…), Prometheus déclenche une alerte, Alertmanager la route, et un
   petit service « notifier » la transforme en e-mail pour l'équipe sécurité.

## Le rôle de chaque technologie

| Technologie | À quoi elle sert ici |
|---|---|
| **Webmail (Node.js / Express / SQLite)** | L'application cible. Elle expose en plus `/metrics` (mesures), écrit des logs au format JSON et envoie des traces. |
| **Gitea + Gitea Actions** | Le serveur Git et le moteur qui exécute la pipeline. Même syntaxe que GitHub Actions. |
| **Gitleaks** | Cherche les secrets (mots de passe, clés, webhooks) dans le code. |
| **Semgrep** | Analyse statique : lit le code sans l'exécuter et repère les failles (injection SQL, XSS…). |
| **npm audit** | Vérifie si les bibliothèques utilisées ont des vulnérabilités connues. |
| **OWASP ZAP** | Analyse dynamique : attaque l'application en fonctionnement. |
| **Security gate (`security/gate.py`)** | Le juge. Il met toutes les alertes sur la même échelle et décide : on passe ou on bloque. |
| **Docker / Docker Compose** | Emballe chaque service dans un conteneur et les démarre ensemble. |
| **Prometheus** | Collecte les mesures chiffrées (latence, CPU, nombre de connexions…). |
| **Loki + Promtail** | Centralise les journaux de l'application. |
| **Jaeger + OpenTelemetry** | Suit chaque requête à travers l'application (traçage). |
| **Grafana** | Affiche tout ça dans des tableaux de bord. |
| **Alertmanager + notifier** | Reçoit les alertes et prévient par e-mail (et Slack/Discord si configuré). |
| **k6** | Génère la charge pour le test de performance. |

## Comment les données circulent

De l'attaque jusqu'au tableau de bord et à la notification :

```mermaid
flowchart TD
    A[Attaque simulée<br/>force brute sur /login] --> WM[Webmail]
    WM -->|expose /metrics| P[(Prometheus)]
    WM -->|logs JSON| PT[Promtail] --> L[(Loki)]
    WM -->|traces OTLP| J[(Jaeger)]
    BB[Sonde Blackbox<br/>teste la disponibilité] --> P

    P -->|règle dépassée| AL[Alertmanager]
    AL -->|webhook| N[notifier]
    N -->|e-mail| SM[Boîte SecOps<br/>dans le Webmail]

    P --> G[Grafana]
    L --> G
    J --> G

    subgraph Visualisation
      G
    end

    G -.->|l'analyste voit<br/>le pic d'échecs| U([Équipe sécurité])
    SM -.->|reçoit l'alerte| U
```

Concrètement, pour l'attaque par force brute : le script envoie des dizaines de
tentatives de connexion échouées. L'application compte chaque échec dans une mesure
(`webmail_login_attempts_total`). Prometheus lit cette mesure toutes les 10 secondes.
Dès que le rythme dépasse 20 échecs par minute, la règle `BruteForceSuspected`
passe en alerte. Alertmanager l'envoie au notifier, qui dépose un e-mail dans la
boîte de l'équipe sécurité. En parallèle, le tableau de bord « Sécurité » de Grafana
montre le pic en direct, et les journaux correspondants sont consultables dans Loki.

## Comment Docker orchestre tout ça

Tout est décrit dans `deploy/docker-compose.yml`. Chaque brique est un **service**
(un conteneur). Ils partagent par défaut un même **réseau** interne, ce qui leur
permet de se joindre par leur nom : le Webmail est `http://webmail:3000` pour
Prometheus, Prometheus est `http://prometheus:9090` pour Grafana, etc.

**Ports exposés sur la machine** (ce que tu ouvres dans le navigateur) :

| Service | Port | Adresse |
|---|---|---|
| Webmail | 8080 | http://localhost:8080 |
| Grafana | 3000 | http://localhost:3000 |
| Prometheus | 9090 | http://localhost:9090 |
| Alertmanager | 9093 | http://localhost:9093 |
| Jaeger | 16686 | http://localhost:16686 |
| Notifier | 9095 | http://localhost:9095 |

**Volumes** : les données qui doivent survivre à un redémarrage (base du Webmail,
historique Prometheus, configuration Grafana, journaux) sont stockées dans des
volumes Docker nommés, listés en bas du fichier compose. Les journaux du Webmail
sont écrits dans un volume partagé que Promtail lit pour les envoyer à Loki.

**Comment Grafana est branché aux sources** : au démarrage, Grafana lit le dossier
`monitoring/grafana/provisioning/`. Il y trouve ses sources de données
(`datasources.yml` : Prometheus, Loki, Jaeger) et ses tableaux de bord, déjà
configurés. Il n'y a donc rien à brancher à la main : tout est versionné dans le
dépôt et rechargé à chaque démarrage.

## Relancer le projet

Prérequis : Docker Desktop installé et **démarré**, puis depuis le dossier `deploy` :

```bash
cp .env.example .env     # puis remplir les valeurs (openssl rand -hex 32 pour les secrets)
docker compose up -d --build
```

Attendre une minute que tout démarre, puis ouvrir Grafana sur http://localhost:3000.

Pour voir la supervision réagir :

```bash
# déclencher une alerte de sécurité (attaque par force brute simulée)
bash scripts/simulate-bruteforce.sh http://localhost:8080 90

# simuler une panne
cd deploy && docker compose stop webmail      # l'alerte WebmailDown se déclenche
docker compose start webmail                  # le service revient, alerte résolue
```

Pour tout arrêter : `docker compose down` (ajouter `-v` pour effacer aussi les
données).

Le détail de la pipeline est dans `docs/pipeline.md`, celui de la supervision dans
`docs/supervision.md`, et le scénario de validation complet avec les résultats
chiffrés dans `docs/scenario-validation.md`.
