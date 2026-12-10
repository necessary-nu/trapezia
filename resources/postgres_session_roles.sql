-- NOLOGIN role for the application process that stores sessions in PostgreSQL.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trapezia_session_runtime') THEN
        CREATE ROLE trapezia_session_runtime NOLOGIN;
    END IF;
END;
$$;

REVOKE ALL ON TABLE sessions FROM PUBLIC;
REVOKE ALL ON TABLE sessions FROM trapezia_session_runtime;

GRANT SELECT, INSERT, DELETE ON TABLE sessions TO trapezia_session_runtime;
GRANT UPDATE (expires_at) ON TABLE sessions TO trapezia_session_runtime;
