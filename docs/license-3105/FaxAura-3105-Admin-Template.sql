-- FAX AURA 3105 — AUTHORIZE A PANEL ADMIN
-- 1. In Supabase > Authentication > Users, create your admin user.
-- 2. Copy that user's UUID and replace the all-zero placeholder below.
-- 3. Run this file in SQL Editor after FaxAura-3105-Keys.sql.
-- This only inserts into the dedicated 3105 admin allowlist; it does not alter keys.
DO $setup$
DECLARE
  admin_uuid uuid := '00000000-0000-0000-0000-000000000000'::uuid;
BEGIN
  IF admin_uuid = '00000000-0000-0000-0000-000000000000'::uuid THEN
    RAISE EXCEPTION 'Replace the zero UUID with the real UUID from Authentication > Users.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM auth.users WHERE id = admin_uuid) THEN
    RAISE EXCEPTION 'That UUID is not in Authentication > Users. Create the user first.';
  END IF;
  INSERT INTO private.faxaura3105_admins (user_id, note)
  VALUES (admin_uuid, 'Fax Aura 3105 panel administrator')
  ON CONFLICT (user_id) DO NOTHING;
END;
$setup$;
