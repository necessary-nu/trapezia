-- Invoke with psql after granting the group roles to deployment-specific login roles:
-- psql -v verifier_login=runtime_login -v manager_login=management_login \
--   -v database=application_database -f resources/postgres_appauth_login_settings.sql

ALTER ROLE :"verifier_login" IN DATABASE :"database" SET statement_timeout = '2s';
ALTER ROLE :"verifier_login" IN DATABASE :"database" SET lock_timeout = '1s';
ALTER ROLE :"verifier_login" IN DATABASE :"database" SET search_path = pg_catalog, public;

ALTER ROLE :"manager_login" IN DATABASE :"database" SET statement_timeout = '5s';
ALTER ROLE :"manager_login" IN DATABASE :"database" SET lock_timeout = '2s';
ALTER ROLE :"manager_login" IN DATABASE :"database" SET search_path = pg_catalog, public;
