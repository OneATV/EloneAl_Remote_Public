-- DESTRUCTIVE: use only for disposable testing databases.
-- This permanently removes organizations, users, devices and audit history.
DROP TABLE audit_events;
DROP TABLE devices;
DROP TABLE users;
DROP TABLE organizations;
DROP TABLE schema_migrations;
