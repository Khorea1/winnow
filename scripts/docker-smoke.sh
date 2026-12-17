#!/usr/bin/env bash
# Production Docker smoke test (issue #49).
#
# Builds the production image and starts it as its default (non-root) user
# against a disposable data directory seeded with an *older-schema* SQLite
# database (user_version=1: no frozen_until, no validation mode/threads).
# Asserts the seeded row is readable through the app after migration, that
# a new write survives a restart, and that the image healthcheck passes.
# No ports are published; all probing happens via `docker exec`.
set -euo pipefail

cd "$(dirname "$0")/.."

SUFFIX="$$-$(date +%s)"
IMAGE="winnow-smoke:${SUFFIX}"
CONTAINER="winnow-smoke-${SUFFIX}"
DATA_DIR="$(mktemp -d)"
PROXY="http://198.51.100.10:8080"
NEW_PROXY="http://198.51.100.11:8080"
SEEDED_SUCCESSES=42

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  docker rmi -f "$IMAGE" >/dev/null 2>&1 || true
  rm -rf "$DATA_DIR"
}
trap cleanup EXIT

echo "==> building production image"
docker build -t "$IMAGE" .

echo "==> seeding disposable data dir with a user_version=1 database"
cat >"$DATA_DIR/config.json" <<'JSON'
{ "port": 8080, "proxyFile": "proxies.txt", "targets": ["example.com:443"], "healthCheckInterval": false }
JSON
printf '%s\n' "$PROXY" >"$DATA_DIR/proxies.txt"
# The container runs as uid 1001; the bind-mounted test dir must be writable.
chmod 0777 "$DATA_DIR"
chmod 0666 "$DATA_DIR/config.json" "$DATA_DIR/proxies.txt"
docker run --rm --user root -v "$DATA_DIR:/srv/data" "$IMAGE" node -e "
const Database = require('better-sqlite3');
const db = new Database('/srv/data/proxies.db');
db.exec(\`
CREATE TABLE proxy_health (
  proxy TEXT NOT NULL, target TEXT NOT NULL DEFAULT '*',
  errors INTEGER NOT NULL DEFAULT 0, successes INTEGER NOT NULL DEFAULT 0,
  latency INTEGER NOT NULL DEFAULT 9999, banned_until INTEGER NOT NULL DEFAULT 0,
  last_ok INTEGER NOT NULL DEFAULT 0, fatal_errors INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (proxy, target));
CREATE TABLE validation_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, started INTEGER NOT NULL,
  finished INTEGER, total INTEGER NOT NULL DEFAULT 0,
  passed INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
  exit_code INTEGER);
INSERT INTO proxy_health (proxy, target, successes, latency)
  VALUES ('$PROXY', '*', $SEEDED_SUCCESSES, 123);
PRAGMA user_version = 1;
\`);
db.close();
require('node:fs').chmodSync('/srv/data/proxies.db', 0o666);
"

stats() {
  docker exec "$CONTAINER" node -e "
fetch('http://localhost:8080/__stats')
  .then(async (r) => { console.log(await r.text()); process.exit(r.ok ? 0 : 1); })
  .catch(() => process.exit(1));
"
}

wait_healthy() {
  for _ in $(seq 1 60); do
    status="$(docker inspect -f '{{.State.Health.Status}}' "$CONTAINER" 2>/dev/null || echo missing)"
    [ "$status" = "healthy" ] && return 0
    [ "$status" = "unhealthy" ] && break
    sleep 1
  done
  echo "container did not become healthy (status: ${status:-unknown})" >&2
  docker logs "$CONTAINER" >&2 || true
  return 1
}

assert_stats() {
  # $1 = expected total, $2 = label
  local json
  json="$(stats)"
  echo "$2: $json"
  JSON="$json" EXPECTED_TOTAL="$1" EXPECTED_SUCCESSES="$SEEDED_SUCCESSES" node -e "
const s = JSON.parse(process.env.JSON);
const top = s.top?.[0];
if (s.total !== Number(process.env.EXPECTED_TOTAL)) throw new Error('total=' + s.total);
if (!top || top.successes !== Number(process.env.EXPECTED_SUCCESSES)) {
  throw new Error('seeded row not readable: ' + JSON.stringify(top));
}
"
}

start() {
  docker run -d --name "$CONTAINER" \
    --health-interval=2s --health-timeout=5s --health-start-period=1s --health-retries=10 \
    -v "$DATA_DIR:/srv/data" "$IMAGE" >/dev/null
}

echo "==> starting image as default user against seeded database"
start
wait_healthy
assert_stats 1 "after first boot (migrated v1 -> current)"

echo "==> writing new state (hot-reload a second proxy) and waiting for flush"
printf '%s\n%s\n' "$PROXY" "$NEW_PROXY" >"$DATA_DIR/proxies.txt"
chmod 0666 "$DATA_DIR/proxies.txt"
for _ in $(seq 1 30); do
  total="$(stats | node -e "let d='';process.stdin.on('data',c=>d+=c).on('end',()=>console.log(JSON.parse(d).total))" || echo 0)"
  [ "$total" = "2" ] && break
  sleep 1
done
[ "$total" = "2" ] || { echo "second proxy never appeared in stats" >&2; docker logs "$CONTAINER" >&2; exit 1; }
# Health flush runs every 5s; give the new row time to reach disk.
sleep 6

echo "==> killing (crash simulation) and asserting restart + write survived"
docker kill "$CONTAINER" >/dev/null
docker rm "$CONTAINER" >/dev/null
# Before the app can reconstruct the entry from proxies.txt, prove the
# second proxy has its own committed row. Keep the WAL beside the DB.
docker run --rm --network none -i -v "$DATA_DIR:/srv/data" \
  -e "NEW_PROXY=$NEW_PROXY" "$IMAGE" node - <<'JS'
const Database = require('better-sqlite3');
const db = new Database('/srv/data/proxies.db', { readonly: true, fileMustExist: true });
try {
  const row = db.prepare('SELECT 1 FROM proxy_health WHERE proxy = ? AND target = ?')
    .get(process.env.NEW_PROXY, '*');
  if (!row) throw new Error('new proxy row missing after crash: ' + process.env.NEW_PROXY);
} finally {
  db.close();
}
JS
start
wait_healthy
assert_stats 2 "after restart"

echo "docker smoke test passed"
