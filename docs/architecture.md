# Architecture technique et justification des choix

## 1. Vue d'ensemble

La plateforme est organisée en **trois blocs** reliés par une même chaîne automatisée :
la sécurité applicative et la supervision partagent le même dépôt, la même pipeline,
le même environnement de test, la même base de métriques (Prometheus) et la même
console (Grafana). Ce n'est donc pas deux projets juxtaposés : les résultats de
sécurité de la pipeline sont des métriques supervisées, et la supervision détecte
aussi des attaques (force brute, CSRF, scan DAST).

```mermaid
flowchart LR
  dev([Développeur]) -- commit / PR --> git[(Dépôt Git<br/>Gitea / GitHub)]
  git -- déclenche --> ci

  subgraph B1[Bloc 1 - Développement et gestion du code source]
    direction TB
    ci{{Pipeline CI/CD}}
    ci --> gl[Gitleaks<br/>secrets]
    ci --> sg[Semgrep<br/>SAST]
    ci --> na[npm audit + CycloneDX<br/>SCA / SBOM]
    ci --> ts[Tests automatisés]
    gl & sg & na & ts --> gate1[Security gate<br/>policy.yml]
    gate1 -- PASS/WARN --> build[Build images<br/>Docker]
    build --> deploy[Déploiement<br/>environnement de test]
    deploy --> zap[OWASP ZAP<br/>DAST authentifié]
    zap --> gate2[Security gate DAST]
    gate2 --> k6[k6<br/>test de charge]
  end

  subgraph B2[Bloc 2 - Webmail en production de test]
    direction TB
    wm[SecureMail<br/>Node.js / Express / SQLite]
    wm -- /metrics --> m((métriques))
    wm -- logs JSON --> l((logs))
    wm -- OTLP --> t((traces))
  end

  subgraph B3[Bloc 3 - Analyse, visualisation et alerting]
    direction TB
    prom[(Prometheus)]
    loki[(Loki)]
    jaeger[(Jaeger)]
    graf[Grafana<br/>3 tableaux de bord]
    am[Alertmanager]
    notif[Notifier]
    prom --> graf
    loki --> graf
    jaeger --> graf
    prom -- règles d'alerte --> am --> notif
  end

  deploy --> wm
  zap -. attaque contrôlée .-> wm
  k6 -. charge .-> wm
  k6 -- remote-write --> prom
  gate1 & gate2 -- Pushgateway --> prom
  gate1 & gate2 -- webhook --> notif
  m --> prom
  l -- Promtail --> loki
  t --> jaeger
  ne[node-exporter<br/>cAdvisor<br/>Blackbox] --> prom
  notif -- e-mail --> wm
  notif -- Slack / Discord --> ext([Équipe])
```

## 2. Composants

| Couche | Composant | Version | Rôle |
|---|---|---|---|
| Gestion du code | Gitea (ou GitHub) | 1.22 | Dépôt Git, Pull Requests, déclenchement des workflows |
| Orchestration CI/CD | Gitea Actions / GitHub Actions + act_runner | 0.2.11 | Exécution de `.github/workflows/devsecops.yml` |
| Secrets | Gitleaks | 8.21 | +150 types de secrets + 2 règles propres au projet |
| SAST | Semgrep CE | 1.188 | 13 règles ciblées (injection SQL, commande, XSS, path traversal, secrets codés en dur...) |
| SCA | npm audit + CycloneDX | npm 10 | Vulnérabilités connues des dépendances de production, SBOM |
| DAST | OWASP ZAP (Automation Framework) | 2.16.1 | Spider + scan passif + scan actif authentifié |
| Décision | `security/gate.py` | - | Normalisation des criticités, seuils, exceptions datées, rapports, métriques, notification |
| Conteneurisation | Docker / Docker Compose | 24+ / v2 | Images multi-étapes, utilisateur non-root, healthchecks, limites CPU/RAM |
| Application | SecureMail (Node.js 22, Express 5, SQLite) | 1.0 | Webmail cible |
| Métriques | Prometheus + Pushgateway | 2.54 / 1.10 | Collecte (scrape 10 s), stockage 15 j, évaluation des règles |
| Hôte / conteneurs | node-exporter, cAdvisor | 1.8 / 0.49 | CPU, RAM, disque, réseau |
| Disponibilité | Blackbox exporter | 0.25 | Sondes HTTP synthétiques (`/healthz`, `/login`) |
| Logs | Promtail + Loki | 3.2 | Centralisation, labels `level`/`event`, rétention 7 j |
| Traces | OpenTelemetry SDK + Jaeger | 1.62 | Traces des requêtes HTTP/Express, corrélées aux logs (`trace_id`) |
| Visualisation | Grafana | 11.3 | Dashboards provisionnés en code |
| Alerting | Alertmanager + notifier | 0.27 | Regroupement, inhibition, routage ➜ e-mail / Slack / Discord |
| Charge | k6 | 0.54 | Scénario utilisateur, seuils SLO, export Prometheus |

## 3. Justification des choix

**Application cible - Webmail développé (plutôt que Roundcube).** Le cahier des charges
autorise les deux. Un Webmail simplifié mais complet (authentification, lecture, envoi,
recherche) permet de maîtriser le code source : on peut y **introduire volontairement une
vulnérabilité** de manière réaliste (scénario 1), écrire des règles SAST adaptées à sa pile
(Express/SQLite/EJS) et l'**instrumenter nativement** (métriques métier comme les échecs de
connexion, logs structurés, traces). Avec Roundcube (PHP), l'instrumentation applicative
aurait été limitée à des exporters externes.

**Gitea + Gitea Actions.** Forge Git légère, auto-hébergeable, et surtout **compatible avec
la syntaxe GitHub Actions** : le même fichier de workflow fonctionne sur GitHub et sur
l'infrastructure locale. Cela évite la dépendance à un service SaaS pour la démonstration
tout en restant transposable.

**Semgrep (SAST).** Moteur open source rapide, règles lisibles en YAML et **testables**
(`semgrep --test`), ce qui permet d'écrire des règles spécifiques à l'application avec un
taux de faux positifs maîtrisé. Les règles portent leur criticité (`metadata.risk`), leur
CWE et leur catégorie OWASP Top 10 2021. SonarQube aurait nécessité un serveur dédié et
une base de données pour un bénéfice faible sur ce périmètre.

**Gitleaks (secrets).** Référence open source, très rapide, règles par défaut étendues
(clés cloud, jetons Slack/GitHub, clés privées...) et extensible (règles projet pour le
secret de session et le jeton d'API interne).

**npm audit + CycloneDX (SCA).** Natif à l'écosystème Node.js, aucune base de vulnérabilités
à héberger, limité aux dépendances réellement déployées (`--omit=dev`). Le SBOM CycloneDX
documente la composition logicielle de chaque build.

**OWASP ZAP (DAST).** Imposé par le cahier des charges ; l'Automation Framework permet un
plan versionné (`zap-plan.yaml`). Le scan est **authentifié** (session injectée via
`ZAP_AUTH_HEADER`) pour couvrir les pages internes, et les jetons anti-CSRF des formulaires
sont régénérés par ZAP pendant le scan actif. Un **compte dédié** (`dast@`) évite qu'un
verrouillage de compte ne bloque le scan.

**Security gate maison.** Les outils n'ont pas la même échelle de criticité. `gate.py`
normalise tout sur CRITICAL/HIGH/MEDIUM/LOW/INFO, applique une **politique déclarative**
(`policy.yml`), gère des **exceptions datées et justifiées** (risque accepté), échoue en
mode *fail-safe* si un rapport manque, et publie le résultat dans Prometheus et par
notification. La politique est versionnée avec le code : tout assouplissement passe par
une revue.

**Prometheus / Loki / Jaeger / Grafana.** Pile open source standard de l'observabilité,
couvrant les trois signaux (métriques, logs, traces) avec une console unique. Loki indexe
uniquement des labels (faible coût), Jaeger reçoit nativement l'OTLP, et Grafana relie un
log à sa trace grâce au `trace_id` écrit par l'application.

**Pushgateway pour la sécurité.** Les jobs CI sont éphémères : ils **poussent** leurs
résultats (nombre de vulnérabilités par outil et criticité, décision, score de risque) que
Prometheus collecte ensuite. Les données de sécurité deviennent des séries temporelles,
affichées et alertées comme les autres.

**Blackbox exporter.** Mesure la disponibilité **vue de l'extérieur** (comme un utilisateur),
complémentaire des métriques internes : un processus vivant mais qui ne répond plus est
détecté.

**k6.** Scénarios en JavaScript (parcours réaliste : connexion, lecture, recherche, envoi),
seuils SLO qui font échouer le job, export direct vers Prometheus (`remote-write`) pour
superposer la charge et le comportement de l'application dans Grafana.

**Notifier.** Alertmanager envoie des webhooks ; le notifier les traduit en e-mails lisibles
déposés dans la boîte `secops@` du Webmail (et, si configurés, Slack/Discord). Il **met en
file d'attente** les e-mails quand le Webmail est indisponible (alerte `WebmailDown`) et les
renvoie au rétablissement.

## 4. Sécurité de l'application (défense en profondeur)

| Menace | Contre-mesure | Vérification automatique |
|---|---|---|
| Injection SQL | Requêtes paramétrées exclusivement | Règle Semgrep `sql-injection-string-concat`, test `recherche résistante à l'injection SQL`, ZAP |
| XSS | Échappement EJS `<%= %>`, CSP stricte (pas de script inline) | Règle `xss-ejs-unescaped-output`, test XSS stockée, ZAP |
| CSRF | Jeton synchroniseur en session, SameSite=Lax | Test `POST sans jeton CSRF refusé`, alerte `CsrfAttackSuspected` |
| Force brute / credential stuffing | bcrypt, verrouillage après 5 échecs, limitation de débit par (IP, compte) | Tests verrouillage et 429, alerte `BruteForceSuspected` |
| Fixation / vol de session | Régénération à la connexion, cookie HttpOnly, expiration 30 min | Test cookie HttpOnly/SameSite |
| IDOR | Filtre `owner_id` sur chaque requête | Test d'accès au message d'un autre utilisateur |
| Énumération de comptes | Temps de réponse constant (hash factice), message générique | - |
| Secrets exposés | Variables d'environnement, `.env` non versionné | Gitleaks |
| Dépendances vulnérables | Lockfile, `npm ci`, image minimale | npm audit, SBOM |
| Fuite d'informations | Pas de `X-Powered-By`, erreurs génériques, redaction des logs | Tests en-têtes, ZAP |
| Conteneur | Utilisateur non-root, limites CPU/RAM, healthcheck | - |

## 5. Flux de données de supervision

| Signal | Source | Transport | Stockage | Exploitation |
|---|---|---|---|---|
| Métriques applicatives | `prom-client` (`/metrics`) | scrape 10 s | Prometheus | Dashboards Performance / Sécurité, alertes |
| Métriques système | node-exporter, cAdvisor | scrape | Prometheus | CPU / RAM hôte et conteneurs |
| Disponibilité | Blackbox (`/healthz`, `/login`) | scrape | Prometheus | Dashboard Disponibilité, `WebmailDown` |
| Sécurité CI/CD | `gate.py` | push (Pushgateway) | Prometheus | Dashboard Sécurité, `SecurityGateBlocked` |
| Charge | k6 | remote-write | Prometheus | Dashboard Performance (section k6) |
| Logs | pino (JSON) | fichier ➜ Promtail | Loki | Journal de sécurité, Explore |
| Traces | OpenTelemetry | OTLP/HTTP | Jaeger | Analyse de latence, lien depuis les logs |
| Alertes | Prometheus | Alertmanager ➜ webhook | - | E-mail SecOps, Slack, Discord |
