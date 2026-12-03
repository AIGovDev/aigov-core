CREATE TABLE IF NOT EXISTS fenced_resource_epochs (
    resource text PRIMARY KEY,
    max_epoch bigint NOT NULL CHECK (max_epoch >= 0)
);
CREATE TABLE IF NOT EXISTS fenced_mutations (
    authorization_id text PRIMARY KEY,
    resource text NOT NULL,
    epoch bigint NOT NULL,
    payload_sha256 text NOT NULL,
    request_sha256 text,
    outcome jsonb NOT NULL
);
ALTER TABLE fenced_mutations ADD COLUMN IF NOT EXISTS request_sha256 text;
CREATE TABLE IF NOT EXISTS fenced_resource_state (
    resource text NOT NULL,
    key text NOT NULL,
    value text NOT NULL,
    epoch bigint NOT NULL,
    PRIMARY KEY (resource, key)
);
