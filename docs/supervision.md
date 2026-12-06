# Supervision, observabilité et alerting

## 1. Collecteurs

| Collecteur | Cible | Configuration |
|---|---|---|
| Prometheus (scrape 10 s) | Webmail `/metrics`, node-exporter, cAdvisor, Pushgateway, Blackbox, Alertmanager, Loki, notifier, Grafana | `monitoring/prometheus/prometheus.yml` |
| Blackbox exporter | Sondes HTTP `GET /healthz` et `GET /login` (code 200 + contenu attendu) | `monitoring/blackbox/blackbox.yml` |
| Promtail | `/var/log/securemail/*.log` (volume partagé avec le Webmail) | `monitoring/promtail/promtail.yml` |
| OpenTelemetry SDK | Requêtes HTTP entrantes, middlewares et routes Express | `webmail/src/tracing.js` |
| k6 | Métriques client (VUs, débit, durée p95/p99) | `-o experimental-prometheus-rw` |

## 2. Métriques applicatives exposées par le Webmail

| Métrique | Type | Labels | Usage |
|---|---|---|---|
| `http_request_duration_seconds` | histogramme | method, route, status_code | temps de réponse p50/p95/p99 (expérience utilisateur) |
| `http_requests_total` | compteur | method, route, status_code | débit, taux d'erreurs, 401/403/429 |
| `webmail_login_attempts_total` | compteur | result (success, failure, locked) | détection de force brute |
| `webmail_security_events_total` | compteur | type (csrf_rejected, rate_limited, forbidden_access) | détection d'attaques |
| `webmail_emails_sent_total` | compteur | - | activité métier |
| `webmail_active_sessions` | jauge | - | sessions actives |
| `process_cpu_seconds_total`, `process_resident_memory_bytes`, `nodejs_eventloop_lag_*`, `nodejs_heap_*` | défaut prom-client | - | CPU, RAM, saturation du processus |

Les routes sont **normalisées** (`/mail/:id`) pour éviter l'explosion de cardinalité.

## 3. Logs

* Format JSON (pino) : `time`, `level`, `service`, `env`, `event`, `msg`, `trace_id`, `span_id`.
* Événements de sécurité : `login_success`, `login_failed`, `login_locked`, `csrf_rejected`,
  `rate_limited`, `message_not_found_or_forbidden`, `internal_api_unauthorized`.
* Données sensibles masquées (`redact` : mot de passe, cookie, en-tête Authorization).
* Promtail extrait `level` et `event` en labels Loki ; `trace_id` en métadonnée structurée.
* Requêtes utiles (Grafana ➜ Explore ➜ Loki) :
  * `{job="securemail", event="login_failed"} | json | line_format "{{.ip}} {{.email}}"`
  * `sum by (event) (count_over_time({job="securemail", level="warn"}[5m]))`

## 4. Traces

`OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318` ; service `securemail`, version = SHA du
commit. Chaque log porte le `trace_id` de la requête : dans Grafana, le champ dérivé
*TraceID* de la source Loki ouvre directement la trace dans Jaeger.

## 5. Tableaux de bord (dossier Grafana « SecureMail »)

Les dashboards sont **générés en code** (`scripts/generate_dashboards.py`) puis provisionnés
au démarrage de Grafana (versionnés, reproductibles).

| Dashboard | Contenu |
|---|---|
| **Performance & expérience utilisateur** | requêtes/s, p95, taux d'erreurs 5xx, CPU et RAM du Webmail, VUs k6 ; percentiles p50/p95/p99 ; débit par route ; CPU (processus, conteneurs, hôte) ; mémoire (RSS, heap, conteneurs) ; latence de la boucle d'événements ; codes HTTP ; section k6 (VUs, débit, durée vue client) |
| **Disponibilité** | état (DISPONIBLE / INDISPONIBLE), disponibilité 24 h vs SLO 99,9 %, uptime, temps de réponse de la sonde, alertes actives, sondes dans le temps, durée par phase, table des alertes en cours, cibles supervisées, erreurs et redémarrages |
| **Sécurité (DevSecOps)** | décision du gate build et DAST (AUTORISÉ / BLOQUÉ), score de risque, vulnérabilités critiques/hautes par outil, historique du score ; authentifications (succès / échecs / verrouillages), événements de sécurité applicatifs, réponses 401/403/423/429, journal Loki des événements de sécurité |

Les alertes déclenchées sont superposées en annotations sur tous les graphiques.

## 6. Règles de déclenchement des alertes (`monitoring/prometheus/alert-rules.yml`)

| Alerte | Condition | Durée | Criticité |
|---|---|---|---|
| `WebmailDown` | `probe_success == 0` | 30 s | critical |
| `WebmailScrapeFailed` | `up{job="webmail"} == 0` | 1 min | critical |
| `WebmailHighLatencyP95` | p95 > 500 ms | 1 min | warning |
| `WebmailHighErrorRate` | 5xx > 5 % des requêtes | 2 min | critical |
| `WebmailHighCPU` | CPU du processus > 80 % d'un cœur | 1 min | warning |
| `WebmailHighMemory` | RSS > 400 Mo (limite 512 Mo) | 2 min | warning |
| `HostHighCPU` | CPU hôte > 85 % | 2 min | warning |
| `BruteForceSuspected` | > 20 échecs de connexion / min | 30 s | critical |
| `CsrfAttackSuspected` | > 30 rejets CSRF / min | 30 s | warning |
| `SecurityGateBlocked` | dernier gate = BLOCK | immédiat | warning |

Chaque alerte porte un résumé, une description, un lien vers le **runbook** et le dashboard.

## 7. Routage et notifications (`monitoring/alertmanager/alertmanager.yml`)

* Regroupement par `alertname` + `severity`, `group_wait` 10 s (5 s pour les critiques),
  répétition toutes les 2 h, notification de **résolution** (`send_resolved`).
* **Inhibition** : quand `WebmailDown` est active, les alertes de performance sont muettes
  (pas de tempête d'alertes pour une même cause).
* Récepteur `notifier` (webhook) ➜ e-mail dans la boîte `secops@securemail.local`
  (« 🔴 [FIRING] BruteForceSuspected (critical) », « 🟢 [RESOLVED] ... ») et, si
  `SLACK_WEBHOOK_URL` / `DISCORD_WEBHOOK_URL` sont définis, message Slack / Discord.
* Les e-mails non délivrables (Webmail en panne) sont **mis en file d'attente** et
  renvoyés toutes les 15 s pendant 1 h.

## 8. Vérification rapide

```bash
curl -s localhost:9090/api/v1/targets | jq '.data.activeTargets[] | {job: .labels.job, health}'
curl -s localhost:9090/api/v1/alerts  | jq '.data.alerts[] | {alert: .labels.alertname, state}'
make attack     # déclenche BruteForceSuspected (≈ 1 min)
docker compose -f deploy/docker-compose.yml stop webmail   # déclenche WebmailDown (≈ 45 s)
```
