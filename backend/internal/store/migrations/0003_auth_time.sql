-- auth_time: when the user last proved their password in this session family.
-- Carried across refresh rotation; bumped only by an explicit re-authentication.
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS auth_time timestamptz NOT NULL DEFAULT now();
