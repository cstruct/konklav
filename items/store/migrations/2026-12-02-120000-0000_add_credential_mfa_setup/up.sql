-- Whether the credential's subject has yet to set up the MFA factors it
-- requires: its partial sessions may then enroll a TOTP factor and complete
-- MFA with it (`authn.mfa.setup`). Cleared once a session completes MFA.
alter table credential add column mfa_setup_pending boolean not null default false;
