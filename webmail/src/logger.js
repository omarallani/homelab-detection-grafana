'use strict';
// Logs structurés JSON (pino) : stdout + fichier collecté par Promtail -> Loki.
// Chaque ligne porte trace_id/span_id quand une trace est active,
// ce qui permet de passer d'un log Loki à la trace Jaeger dans Grafana.
const fs = require('fs');
const path = require('path');
const pino = require('pino');
const { trace } = require('@opentelemetry/api');

const streams = [{ stream: process.stdout }];
const logFile = process.env.LOG_FILE;
if (logFile) {
  fs.mkdirSync(path.dirname(logFile), { recursive: true });
  streams.push({ stream: pino.destination({ dest: logFile, sync: false, mkdir: true }) });
}

const logger = pino(
  {
    level: process.env.LOG_LEVEL || 'info',
    base: { service: 'securemail', env: process.env.APP_ENV || 'test' },
    timestamp: pino.stdTimeFunctions.isoTime,
    // Jamais de secrets dans les logs
    redact: ['password', 'req.headers.cookie', 'req.headers.authorization', '*.password'],
    mixin() {
      const span = trace.getActiveSpan();
      if (!span) return {};
      const ctx = span.spanContext();
      return { trace_id: ctx.traceId, span_id: ctx.spanId };
    },
  },
  pino.multistream(streams),
);

module.exports = logger;
