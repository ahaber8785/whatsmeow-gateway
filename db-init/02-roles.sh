#!/bin/sh
# Split-role setup (M-3, red-team hardening 2026-12-21). Runs on FIRST
# init only (docker-entrypoint-initdb.d), after 01-databases.sql has
# created the two databases: re-own each database to its own
# least-privilege role and cut PUBLIC connect. The gateway service
# connects as wmgw_device (wm_device ONLY — whatsmeow sqlstore: device
# identity + Signal/app-state keys) and wmgw_msg (wm_messages ONLY —
# our read model). The bootstrap superuser (POSTGRES_USER) is retained
# for container init/maintenance; the application never connects as it.
# Passwords arrive via the db service environment (host .env), never
# from this repo. Note the init scripts do not re-run on an existing
# volume; apply the same statements manually when migrating one.
set -eu
# NEW-1 (red-team re-audit, 2026-12-21): fail closed if either role
# password is empty or unset — a fresh install must never create
# Postgres roles with empty passwords.
if [ -z "${WMGW_DEVICE_DB_PASSWORD:-}" ]; then
  echo "02-roles.sh: WMGW_DEVICE_DB_PASSWORD is empty or unset; refusing to create roles with empty passwords" >&2
  exit 1
fi
if [ -z "${WMGW_MSG_DB_PASSWORD:-}" ]; then
  echo "02-roles.sh: WMGW_MSG_DB_PASSWORD is empty or unset; refusing to create roles with empty passwords" >&2
  exit 1
fi
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<-EOSQL
  CREATE ROLE wmgw_device LOGIN PASSWORD '${WMGW_DEVICE_DB_PASSWORD}';
  CREATE ROLE wmgw_msg LOGIN PASSWORD '${WMGW_MSG_DB_PASSWORD}';
  ALTER DATABASE wm_device OWNER TO wmgw_device;
  ALTER DATABASE wm_messages OWNER TO wmgw_msg;
  REVOKE CONNECT ON DATABASE wm_device FROM PUBLIC;
  REVOKE CONNECT ON DATABASE wm_messages FROM PUBLIC;
  GRANT CONNECT ON DATABASE wm_device TO wmgw_device;
  GRANT CONNECT ON DATABASE wm_messages TO wmgw_msg;
EOSQL
