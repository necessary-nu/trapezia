-- NOLOGIN role for the application process that performs passkey ceremonies and management.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trapezia_passkey_runtime') THEN
        CREATE ROLE trapezia_passkey_runtime NOLOGIN;
    END IF;
END;
$$;

REVOKE ALL ON TABLE passkey_accounts, passkeys, auth_ceremonies FROM PUBLIC;
REVOKE ALL ON TABLE passkey_accounts, passkeys, auth_ceremonies
    FROM trapezia_passkey_runtime;

GRANT SELECT ON TABLE passkey_accounts, passkeys, auth_ceremonies
    TO trapezia_passkey_runtime;
GRANT INSERT ON TABLE passkey_accounts, passkeys, auth_ceremonies
    TO trapezia_passkey_runtime;
GRANT DELETE ON TABLE auth_ceremonies TO trapezia_passkey_runtime;
GRANT UPDATE (credential, label, last_used_at, revoked_at, row_version)
    ON TABLE passkeys TO trapezia_passkey_runtime;
