#!/bin/sh
set -e
(cd ./npm/test/mlkem/runtimes/cloudflare && npm ci && npm run typecheck && npm run test)
(cd ./npm/test/webpqc-mldsa/runtimes/cloudflare && npm ci && npm run typecheck && npm run test)
(cd ./npm/test/webpqc-hqc/runtimes/cloudflare && npm ci && npm run typecheck && npm run test)
(cd ./npm/test/webpqc-slhdsa/runtimes/cloudflare && npm ci && npm run typecheck && npm run test)
(cd ./npm/test/webpqc-fndsa/runtimes/cloudflare && npm ci && npm run typecheck && npm run test)
(cd ./npm/test/webpqc-jose/runtimes/cloudflare && npm ci && npm run typecheck && npm run test)
