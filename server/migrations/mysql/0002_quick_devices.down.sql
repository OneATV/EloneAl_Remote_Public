-- DESTRUCTIVE, for disposable CI/test databases ONLY.
DROP TABLE quick_devices;
DELETE FROM schema_migrations WHERE version = '0002_quick_devices';
