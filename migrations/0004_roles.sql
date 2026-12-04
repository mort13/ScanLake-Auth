-- ScanLake role of the account, set by an admin in the Dashboard's Admin tab.
-- 'member' for every Discord login; 'analyst' may see the Dashboard map with every player's
-- uploaded ship positions. Admins (ADMIN_DISCORD_IDS) count as analysts without this column.
ALTER TABLE accounts ADD COLUMN role TEXT NOT NULL DEFAULT 'member'
  CHECK (role IN ('member', 'analyst'));
