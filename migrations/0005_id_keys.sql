-- Device keys: which installs (a Capture browser, a Desktop PC) may upload under a ScanLake userId.
-- Only the SHA-256 of a key is stored, and nothing here refers to a Discord account.
--   userId linked in `user_ids`: only the keys listed here may upload.
--   userId not linked:           anyone may; the first key seen is kept, as proof for linking it later.
CREATE TABLE id_keys (
  user_id    TEXT NOT NULL,
  key_hash   TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, key_hash)
);
