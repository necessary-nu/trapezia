-- NOLOGIN role for the application process that runs GitHub logins.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trapezia_github_runtime') THEN
        CREATE ROLE trapezia_github_runtime NOLOGIN;
    END IF;
END;
$$;

REVOKE ALL ON TABLE github_login_flows FROM PUBLIC;
REVOKE ALL ON TABLE github_login_flows FROM trapezia_github_runtime;

GRANT SELECT, INSERT, DELETE ON TABLE github_login_flows TO trapezia_github_runtime;
