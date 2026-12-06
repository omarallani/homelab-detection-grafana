# Chaîne CI/CD DevSecOps

Fichier : [`.github/workflows/devsecops.yml`](../.github/workflows/devsecops.yml) - exécuté
à l'identique par **Gitea Actions** (démonstration) et **GitHub Actions**.

## 1. Déclencheurs

| Événement | Jobs exécutés |
|---|---|
| `push` sur n'importe quelle branche | analyses + security gate |
| `push` sur `main` | analyses + gate + **déploiement + DAST + charge** |
| `pull_request` vers `main` | analyses + gate (le résultat conditionne la fusion) |
| `workflow_dispatch` | exécution manuelle |

Recommandation de configuration du dépôt : protéger `main` (fusion uniquement par PR) et
rendre le job *Security gate* obligatoire (*required status check*).

## 2. Enchaînement

```
secrets-scan ┐
sast ────────┤
sca ─────────┼──► security-gate ──► deploy-test ──► dast ──► load-test
tests ───────┘   (if: always())     (main only)
```

* Les quatre analyses s'exécutent **en parallèle**.
* Le *security gate* s'exécute **même si une analyse a échoué** (`if: always()`) : un rapport
  manquant est traité comme bloquant (*fail-safe*).
* `deploy-test`, `dast` et `load-test` s'exécutent sur le runner **auto-hébergé** de
  l'environnement de test (`runs-on: self-hosted`), car ils agissent sur un environnement
  persistant.
* Chaque job publie ses rapports en artefacts (`report-*`, `security-report-*`). L'action
  composite `.github/actions/upload-reports` choisit l'action compatible selon la forge.

## 3. Configuration des analyses

### Secret scanning - Gitleaks (`security/gitleaks.toml`)
* `useDefault = true` : toutes les règles officielles (AWS, GCP, Slack, GitHub, clés privées, JWT...).
* Règles projet : `securemail-internal-api-token`, `securemail-session-secret`.
* Liste blanche limitée aux fixtures de test et au `.env.example` (valeurs factices).
* Commande : `gitleaks dir . --config security/gitleaks.toml --redact --report-format json`.
* Toute fuite est classée **CRITICAL** (rotation du secret obligatoire, même s'il est retiré du code).

### SAST - Semgrep (`security/semgrep/webmail-rules.yml`)
13 règles, chacune avec `metadata.risk`, CWE et catégorie OWASP Top 10 2021 :

| Règle | Criticité | CWE |
|---|---|---|
| `sql-injection-string-concat` | CRITICAL | CWE-89 |
| `command-injection-child-process` | CRITICAL | CWE-78 |
| `code-injection-eval` | CRITICAL | CWE-95 |
| `xss-ejs-unescaped-output` | HIGH | CWE-79 |
| `xss-reflected-res-send` | HIGH | CWE-79 |
| `path-traversal-user-input` | HIGH | CWE-22 |
| `hardcoded-session-secret` | HIGH | CWE-798 |
| `tls-verification-disabled` | HIGH | CWE-295 |
| `open-redirect` | MEDIUM | CWE-601 |
| `weak-hash-algorithm` | MEDIUM | CWE-327 |
| `cookie-without-httponly` | MEDIUM | CWE-1004 |
| `sensitive-data-in-logs` | MEDIUM | CWE-532 |
| `insecure-randomness` | LOW | CWE-338 |

Les règles sont **testées** à chaque exécution (`semgrep --test security/semgrep/`) à partir
des fichiers annotés `webmail-rules.js` / `webmail-rules.ejs` (`ruleid:` = doit détecter,
`ok:` = ne doit pas détecter) : une règle qui régresse fait échouer le job.

### SCA - npm audit + SBOM
* `npm audit --omit=dev --json` : uniquement les dépendances embarquées dans l'image.
* Criticités npm `critical/high/moderate/low` ➜ `CRITICAL/HIGH/MEDIUM/LOW` ; une
  vulnérabilité **sans correctif disponible** est rétrogradée d'un niveau (elle doit alors
  faire l'objet d'une exception documentée).
* SBOM CycloneDX (`reports/sbom.cdx.json`) publié en artefact.

### Tests automatisés
`node --test` + supertest, 18 tests dont 11 tests de sécurité (en-têtes, CSRF, cookie,
verrouillage, limitation de débit, XSS, injection SQL, IDOR, API interne). Résultat JUnit
publié et lu par le security gate.

### DAST - OWASP ZAP (`security/zap/zap-plan.yaml`, `security/zap/run-dast.sh`)
1. `run-dast.sh` ouvre une session avec le compte dédié `dast@securemail.local` ;
2. la session est injectée dans chaque requête (`ZAP_AUTH_HEADER=Cookie`) ;
3. plan : `passiveScan-config` ➜ `spider` (2 min max) ➜ `passiveScan-wait` ➜
   `activeScan` (force LOW, seuil MEDIUM, 6 min max) ➜ rapports JSON + HTML ;
4. exclusions : `/logout` (préserver la session), `/static`, `/metrics`.

## 4. Politique de blocage (`security/policy.yml`)

| Étape | Bloque (BLOCK) | Avertit (WARN) |
|---|---|---|
| `build` (secrets, SAST, SCA, tests) | CRITICAL > 0, HIGH > 0, échec de tests, rapport manquant | MEDIUM > 0 |
| `dast` (ZAP) | CRITICAL > 0, HIGH > 0 | MEDIUM > 0 |

* **Score de risque** = Σ poids (CRITICAL 10, HIGH 5, MEDIUM 2, LOW 1) des vulnérabilités ouvertes.
* **Exceptions** : identifiant, outil, règle, justification, approbateur, **date d'expiration**.
  Une exception expirée n'est plus appliquée : la vulnérabilité redevient bloquante.
  Exemple fourni : alerte ZAP 10055 (*CSP: Wildcard Directive* sur `font-src`) acceptée
  jusqu'au 31/03/2027 avec ticket de correction.

### Sorties du security gate
* console du job (tableau récapitulatif + décision) et résumé du job (`GITHUB_STEP_SUMMARY`) ;
* `reports/security-report-<étape>.html` (rapport lisible) et `security-summary-<étape>.json` ;
* métriques Pushgateway : `devsecops_findings{tool,severity}`, `devsecops_gate_status`,
  `devsecops_risk_score`, `devsecops_pipeline_info{commit,branch,decision}` ;
* notification au notifier (e-mail « ⛔ Pipeline BLOQUÉE ... » ou « ✅ Pipeline validée ... ») ;
* code de sortie 1 si BLOCK ➜ le job échoue ➜ `deploy-test` n'est pas exécuté.

## 5. Déploiement

* Le fichier `.env` du serveur de test (`DEPLOY_ENV_FILE`) ou, à défaut, les secrets du dépôt
  (`SESSION_SECRET`, `INTERNAL_API_TOKEN`, `GRAFANA_ADMIN_PASSWORD`) alimentent la configuration.
* `APP_VERSION` = SHA court du commit (visible dans `/healthz` et les traces).
* `docker compose up -d --build --wait --no-deps webmail notifier` : seule l'application est
  redéployée, la plateforme de supervision reste en place ; `--wait` attend les healthchecks.
* Test de fumée sur `/healthz`.

## 6. Variables du runner auto-hébergé

| Variable | Exemple | Usage |
|---|---|---|
| `DEPLOY_ENV_FILE` | `/opt/securemail/test.env` | configuration (secrets) de l'environnement de test |
| `PUSHGATEWAY_URL` | `http://localhost:9091` | publication des métriques de sécurité |
| `NOTIFY_URL` | `http://localhost:9095/pipeline` | notification du résultat |
| `ZAP_BIN` | `/opt/zap/zap.sh` | binaire OWASP ZAP (sinon installé par le job) |

Installation du runner Gitea : `act_runner register --instance <url> --token <jeton> --labels ubuntu-latest:host,self-hosted:host`
puis `act_runner daemon`. Pour GitHub : *Settings ➜ Actions ➜ Runners ➜ New self-hosted runner*.
