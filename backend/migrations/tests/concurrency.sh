#!/usr/bin/env bash
# Audit-chain concurrency check (T1.1). Run against a FRESHLY migrated database.
# Many writers append at the same time; the chain must stay contiguous and verify as valid.
#
#   PSQL="psql -h localhost -U postgres -d serein" ./tests/concurrency.sh
#
# History: an earlier version assigned ids from an identity column BEFORE the head lock, so event
# order and chain order could diverge under load. This test exists to catch that class of bug.
set -euo pipefail
PSQL=${PSQL:?set PSQL, e.g. PSQL="psql -h localhost -U postgres -d serein"}
WRITERS=${WRITERS:-6}
BATCH=${BATCH:-40}      # rows per writer, all inside ONE transaction (holds the lock longer)
SINGLES=${SINGLES:-10}  # single-row transactions per writer (many lock hand-offs)

q() { $PSQL -v ON_ERROR_STOP=1 -q -At "$@"; }
before=$(q -c "SELECT count(*) FROM audit_events")

pids=()
for i in $(seq 1 "$WRITERS"); do
  q -c "SET ROLE serein_app" -o /dev/null -c "DO \$\$ BEGIN FOR n IN 1..$BATCH LOOP
        INSERT INTO audit_events(actor_name, action, outcome, correlation_id)
        VALUES ('batch$i', 'test.concurrent', 'success', 'b$i-' || n); END LOOP; END \$\$" &
  pids+=($!)
  ( for n in $(seq 1 "$SINGLES"); do
      q -c "SET ROLE serein_app" -o /dev/null -c "INSERT INTO audit_events(actor_name, action, outcome, correlation_id)
            VALUES ('single$i', 'test.concurrent', 'success', 's$i-$n')"
    done ) &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done

expected=$(( before + WRITERS * (BATCH + SINGLES) ))
read -r count maxid < <(q -F ' ' -c "SELECT count(*), max(id) FROM audit_events")
read -r valid checked broken reason < <(q -F '|' -c "SELECT valid, events_checked, coalesce(first_broken_id::text,'-'), coalesce(reason,'-') FROM audit_verify()" | tr '|' ' ')

echo "events: $count (expected $expected), max id: $maxid, verify: valid=$valid checked=$checked broken_at=$broken"
[ "$count" -eq "$expected" ] || { echo "FAIL: lost or duplicated events"; exit 1; }
[ "$count" -eq "$maxid" ]    || { echo "FAIL: ids are not contiguous"; exit 1; }
[ "$valid" = "t" ]           || { echo "FAIL: chain does not verify ($reason)"; exit 1; }
echo "PASS: $WRITERS concurrent writers, chain contiguous and valid"
