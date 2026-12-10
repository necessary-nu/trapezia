-- NOLOGIN role for the application process that runs GitHub logins.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trapezia_github_runtime') THEN
        CREATE ROLE trapezia_github_runtime NOLOGIN;
    END IF;
END;
$$;

REVOKE ALL ON TABLE github_login_flows, github_identities FROM PUBLIC;
REVOKE ALL ON TABLE github_login_flows, github_identities FROM trapezia_github_runtime;

GRANT SELECT, INSERT, DELETE ON TABLE github_login_flows TO trapezia_github_runtime;
GRANT SELECT, INSERT ON TABLE github_identities TO trapezia_github_runtime;
GRANT UPDATE (login, last_login_at) ON TABLE github_identities TO trapezia_github_runtime;

-- PgGitHubIdentities::provision_user creates users, so the runtime also needs to read and insert
-- them. It cannot change or delete an existing user.
GRANT SELECT, INSERT ON TABLE users TO trapezia_github_runtime;
