-- These are NOLOGIN group roles. Grant one of them to each deployment-specific login role.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trapezia_appauth_verifier') THEN
        CREATE ROLE trapezia_appauth_verifier NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trapezia_appauth_manager') THEN
        CREATE ROLE trapezia_appauth_manager NOLOGIN;
    END IF;
END;
$$;

REVOKE ALL ON TABLE appauth, appauth_credentials FROM PUBLIC;
REVOKE ALL ON TABLE appauth, appauth_credentials
    FROM trapezia_appauth_verifier, trapezia_appauth_manager;

GRANT SELECT ON TABLE appauth, appauth_credentials TO trapezia_appauth_verifier;

GRANT INSERT ON TABLE appauth, appauth_credentials TO trapezia_appauth_manager;
GRANT SELECT (id, disabled_at) ON TABLE appauth TO trapezia_appauth_manager;
GRANT SELECT (id, revoked_at) ON TABLE appauth_credentials TO trapezia_appauth_manager;
GRANT UPDATE (disabled_at) ON TABLE appauth TO trapezia_appauth_manager;
GRANT UPDATE (revoked_at) ON TABLE appauth_credentials TO trapezia_appauth_manager;
