-- Destructive: only for disposable databases. Removes durable TLS bindings.
DROP TABLE quick_device_tls;
DELETE FROM schema_migrations WHERE version = '0003_quick_device_tls';
