-- +goose Up
-- A bulk or scheduled advisory import withholds a record it cannot merge safely, for example one that joins
-- several CVE identities. The import reported the record to the operator who ran it, but nothing kept it,
-- so a later scan of an affected package read as complete coverage while the catalog was missing that
-- record. These tables keep each withheld record by its source identity, with the (ecosystem, package)
-- keys it names, so a scan can disclose it. A later import that merges the record deletes its row.
--
-- Global reference data, like advisories: no tenant column and no row level security. The payload is the
-- record as the source delivered it, after the materializer's normalization.
--
-- Backward compatible: binaries that predate this change never read or write these tables.
CREATE TABLE advisory_withheld_records (
    source_id   text        NOT NULL,
    record_id   text        NOT NULL,
    reason      text        NOT NULL,
    identities  text[]      NOT NULL DEFAULT '{}',
    data        jsonb       NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, record_id)
);

CREATE TABLE advisory_withheld_packages (
    source_id text NOT NULL,
    record_id text NOT NULL,
    ecosystem text NOT NULL,
    package   text NOT NULL,
    PRIMARY KEY (source_id, record_id, ecosystem, package),
    FOREIGN KEY (source_id, record_id) REFERENCES advisory_withheld_records (source_id, record_id) ON DELETE CASCADE
);

CREATE INDEX advisory_withheld_packages_key_idx ON advisory_withheld_packages (ecosystem, package);

-- +goose Down
DROP TABLE IF EXISTS advisory_withheld_packages;
DROP TABLE IF EXISTS advisory_withheld_records;
