-- knowledge.db 스키마 1.0. 각 표와 열의 뜻은 vulnerability-data-spec-ko.md 3절.
CREATE TABLE meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE source (
  id TEXT PRIMARY KEY,
  publisher TEXT NOT NULL,
  authority TEXT NOT NULL,
  license TEXT NOT NULL,
  attribution TEXT NOT NULL,
  data_date TEXT NOT NULL,
  upstream_version TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE source_file (
  sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64),
  source_id TEXT NOT NULL REFERENCES source,
  logical_path TEXT NOT NULL,
  size INTEGER NOT NULL CHECK (size >= 0)
) WITHOUT ROWID;

CREATE TABLE record (
  id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL REFERENCES source,
  file TEXT NOT NULL REFERENCES source_file,
  locator TEXT NOT NULL CHECK (json_valid(locator)),
  content_hash TEXT NOT NULL CHECK (length(content_hash) = 64),
  state TEXT NOT NULL CHECK (state IN ('active','withdrawn','rejected','removed_at_source','quarantined')),
  published TEXT,
  updated TEXT,
  license TEXT  -- source.license와 다를 때만
) WITHOUT ROWID;

CREATE TABLE entity (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('vulnerability','advisory','product','weakness','attack_pattern')),
  granularity TEXT CHECK (granularity IN ('single','advisory_set')),
  label TEXT,
  CHECK ((kind = 'vulnerability') = (granularity IS NOT NULL))
) WITHOUT ROWID;

CREATE TABLE identifier (
  value TEXT PRIMARY KEY,
  entity_id TEXT NOT NULL REFERENCES entity
) WITHOUT ROWID;
CREATE INDEX identifier_entity ON identifier(entity_id);

CREATE TABLE alias_assertion (
  a TEXT NOT NULL,
  b TEXT NOT NULL,
  relation TEXT NOT NULL CHECK (relation IN ('alias','upstream','related')),
  record_id TEXT NOT NULL REFERENCES record,
  PRIMARY KEY (a, b, relation, record_id)
) WITHOUT ROWID;

CREATE TABLE claim (
  id TEXT PRIMARY KEY CHECK (length(id) = 64),
  subject TEXT NOT NULL REFERENCES entity,
  predicate TEXT NOT NULL CHECK (predicate IN (
    'hasNotice','describes','mentions','product_status','fixed_in','informational',
    'affects','doesNotAffect','fixedIn','underInvestigationFor',
    'hasWeakness','hasAttackPattern','hasAssessment','catalogEntry',
    'withdrawn','replacedBy','hasTag')),
  object TEXT REFERENCES entity,
  value TEXT CHECK (value IS NULL OR json_valid(value)),
  asserter TEXT NOT NULL,
  derivation TEXT NOT NULL CHECK (derivation = 'verbatim' OR derivation GLOB 'parsed:?*'),
  record_id TEXT NOT NULL REFERENCES record,
  locator TEXT NOT NULL CHECK (json_valid(locator))
) WITHOUT ROWID;
CREATE INDEX claim_subject ON claim(subject, predicate);
CREATE INDEX claim_object ON claim(object, predicate);
CREATE INDEX claim_record ON claim(record_id);

CREATE TABLE issue (
  id TEXT PRIMARY KEY CHECK (length(id) = 64),
  kind TEXT NOT NULL CHECK (kind IN (
    'conflict_fixed','conflict_verdict','conflict_severity','conflict_identity',
    'alias_rejected','lint','not_evaluable','unlinked','dangling_id',
    'attachment_unavailable','source_lag','quarantined')),
  subject TEXT NOT NULL,
  predicate TEXT NOT NULL,
  detail TEXT NOT NULL CHECK (json_valid(detail))
) WITHOUT ROWID;
CREATE INDEX issue_subject ON issue(subject, kind);

CREATE TABLE unlinked_product (
  name_key TEXT NOT NULL,
  vendor_key TEXT NOT NULL,  -- 공급자 이름이 없으면 ''
  record_id TEXT NOT NULL REFERENCES record,
  PRIMARY KEY (name_key, vendor_key, record_id)
) WITHOUT ROWID;

CREATE TABLE name_index (
  key TEXT NOT NULL,
  entity_id TEXT NOT NULL REFERENCES entity,
  PRIMARY KEY (key, entity_id)
) WITHOUT ROWID;

CREATE VIRTUAL TABLE name_fts USING fts5(key, entity_id UNINDEXED, tokenize='trigram');
