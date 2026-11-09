'use strict';
// Traces distribuées : OpenTelemetry -> OTLP/HTTP -> Jaeger (port 4318).
// Chargé avant l'application avec `node --require ./src/tracing.js`.
// Désactivable avec OTEL_SDK_DISABLED=true (tests unitaires).

if (process.env.OTEL_SDK_DISABLED === 'true') {
  module.exports = {};
  return;
}

const { NodeSDK } = require('@opentelemetry/sdk-node');
const { OTLPTraceExporter } = require('@opentelemetry/exporter-trace-otlp-http');
const { HttpInstrumentation } = require('@opentelemetry/instrumentation-http');
const { ExpressInstrumentation } = require('@opentelemetry/instrumentation-express');
const { resourceFromAttributes } = require('@opentelemetry/resources');
const { ATTR_SERVICE_NAME, ATTR_SERVICE_VERSION } = require('@opentelemetry/semantic-conventions');

const endpoint = process.env.OTEL_EXPORTER_OTLP_ENDPOINT || 'http://localhost:4318';

const sdk = new NodeSDK({
  resource: resourceFromAttributes({
    [ATTR_SERVICE_NAME]: process.env.OTEL_SERVICE_NAME || 'securemail',
    [ATTR_SERVICE_VERSION]: process.env.APP_VERSION || 'dev',
    'deployment.environment': process.env.APP_ENV || 'test',
  }),
  traceExporter: new OTLPTraceExporter({ url: `${endpoint}/v1/traces` }),
  instrumentations: [
    new HttpInstrumentation({
      // on ne trace pas le scraping Prometheus ni les sondes de santé
      ignoreIncomingRequestHook: (req) => ['/metrics', '/healthz'].includes(req.url),
    }),
    new ExpressInstrumentation(),
  ],
});

sdk.start();
module.exports = sdk;
