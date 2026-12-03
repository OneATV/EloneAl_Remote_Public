-- EloneAl Remote — NEW INSTALL ONLY (MySQL 8.4).
-- Run with: cd <repo root>; sudo mysql < server/setup/01-new-databases.sql
-- Never run against an existing installation. No DROP / no data transfer.
-- The mysql client 'source' command resolves relative to current directory.

CREATE DATABASE eloneal_remote
  CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE DATABASE eloneal_authority
  CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;

USE eloneal_remote;
source server/migrations/mysql/0001_foundation.up.sql
source server/migrations/mysql/0002_quick_devices.up.sql
source server/migrations/mysql/0003_quick_device_tls.up.sql
source server/migrations/mysql/0004_quick_device_expiry.up.sql

USE eloneal_authority;
source server/migrations/mysql/authority/0001_authority_schema.up.sql

SELECT table_schema, COUNT(*) AS tables_created
  FROM information_schema.tables
 WHERE table_schema IN ('eloneal_remote','eloneal_authority')
 GROUP BY table_schema
 ORDER BY table_schema;
