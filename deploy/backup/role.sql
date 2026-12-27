-- The database role that makes backups (docs/recovery.md). It reads everything, every tenant's rows included,
-- and all it can write is that a backup was made. backup/setup.sh and backup/restore.sh run this as the
-- superuser; the psql variable "password" is the role's password.
SELECT 'CREATE ROLE honeybee_backup' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'honeybee_backup') \gexec
ALTER ROLE honeybee_backup LOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'password';
GRANT pg_read_all_data TO honeybee_backup;
-- Not there yet in the empty database that a backup is restored into: the backup brings this right along.
SELECT 'GRANT INSERT ON maintenance_runs TO honeybee_backup' WHERE to_regclass('public.maintenance_runs') IS NOT NULL \gexec
