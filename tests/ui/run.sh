#!/usr/bin/env bash
# Testes da interface do painel em jsdom (nao substituem testes em browsers reais).
# Requer: node >= 18 e `npm i jsdom` nesta pasta.
set -e
cd "$(dirname "$0")"
run() {  # $1 = MFA (0|1), $2 = ficheiro de teste
  rm -f /tmp/kyc-ui.db
  MFA=$1 python serve.py > /tmp/kyc-ui.log 2>&1 &
  PID=$!
  for i in $(seq 1 30); do curl -s localhost:8765/healthz >/dev/null && break; sleep 0.5; done
  python seed.py
  node "$2" && RC=0 || RC=$?
  kill $PID 2>/dev/null; wait $PID 2>/dev/null || true
  return $RC
}
run 0 ui.test.js
run 1 ui.mfa.test.js
