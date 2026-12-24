-- knowledge.db 스키마 1.0. 각 표와 열의 뜻은 vulnerability-data-spec-ko.md 3절.
-- n은 이 파일 안에서만 쓰는 번호다. 빌드마다 바뀌므로 파일 밖에 저장하지 않는다(명세서 6절).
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
  n INTEGER PRIMARY KEY,
  sha256 TEXT NOT NULL UNIQUE CHECK (length(sha256) = 64),
  source_id TEXT NOT NULL REFERENCES source,
  logical_path TEXT NOT NULL,
  size INTEGER NOT NULL CHECK (size >= 0)
);

CREATE TABLE record (
  n INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  source_id TEXT NOT NULL REFERENCES source,
  file INTEGER NOT NULL REFERENCES source_file,
  locator TEXT NOT NULL CHECK (json_valid(locator)),
  content_hash TEXT NOT NULL CHECK (length(content_hash) = 64),
  state TEXT NOT NULL CHECK (state IN ('active','withdrawn','rejected','removed_at_source','quarantined')),
  published TEXT,
  updated TEXT,
  license TEXT  -- source.license와 다를 때만
);

CREATE TABLE entity (
  n INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('vulnerability','advisory','product','weakness','attack_pattern')),
  granularity TEXT CHECK (granularity IN ('single','advisory_set')),
  label TEXT,
  CHECK ((kind = 'vulnerability') = (granularity IS NOT NULL))
);

CREATE TABLE identifier (
  value TEXT PRIMARY KEY,
  entity INTEGER NOT NULL REFERENCES entity
) WITHOUT ROWID;
CREATE INDEX identifier_entity ON identifier(entity);

CREATE TABLE alias_assertion (
  a TEXT NOT NULL,
  b TEXT NOT NULL,
  relation TEXT NOT NULL CHECK (relation IN ('alias','upstream','related')),
  record INTEGER NOT NULL REFERENCES record,
  PRIMARY KEY (a, b, relation, record)
) WITHOUT ROWID;

-- 여러 주장이 함께 쓰는 조건 원문(NVD configurations와 CVE cpeApplicability의 AND·running-on). 주장의 value.condition.ref가 locator를 가리킨다.
CREATE TABLE condition (
  record INTEGER NOT NULL REFERENCES record,
  locator TEXT NOT NULL,
  content TEXT NOT NULL CHECK (json_valid(content)),
  PRIMARY KEY (record, locator)
) WITHOUT ROWID;

CREATE TABLE claim (
  n INTEGER PRIMARY KEY,
  subject INTEGER NOT NULL REFERENCES entity,
  predicate TEXT NOT NULL CHECK (predicate IN (
    'hasNotice','describes','mentions','product_status','fixed_in','informational',
    'affects','doesNotAffect','fixedIn','underInvestigationFor',
    'hasWeakness','hasAttackPattern','hasAssessment','catalogEntry',
    'withdrawn','replacedBy','hasTag','hasReference')),
  object INTEGER REFERENCES entity,
  value TEXT CHECK (value IS NULL OR json_valid(value)),
  asserter TEXT NOT NULL,
  derivation TEXT NOT NULL CHECK (derivation = 'verbatim' OR derivation GLOB 'parsed:?*'),
  record INTEGER NOT NULL REFERENCES record,
  locator TEXT NOT NULL CHECK (json_valid(locator))
);
CREATE INDEX claim_subject ON claim(subject, predicate);
CREATE INDEX claim_object ON claim(object, predicate) WHERE object IS NOT NULL;
CREATE INDEX claim_record ON claim(record);

-- 번호를 ID로 되돌린 주장. claim-value.schema.json은 이 모양을 검사한다.
CREATE VIEW claim_row AS
SELECT c.n, s.id AS subject, c.predicate, o.id AS object, c.value, c.asserter, c.derivation,
       r.id AS record_id, c.locator, r.locator AS record_locator, r.state, f.sha256, f.logical_path
FROM claim c JOIN entity s ON s.n = c.subject LEFT JOIN entity o ON o.n = c.object
     JOIN record r ON r.n = c.record JOIN source_file f ON f.n = r.file;

CREATE TABLE issue (
  n INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN (
    'conflict_fixed','conflict_verdict','conflict_severity','conflict_identity',
    'alias_rejected','lint','dangling_id',
    'attachment_unavailable','source_lag','quarantined')),
  subject INTEGER NOT NULL REFERENCES entity,
  predicate TEXT NOT NULL,
  detail TEXT NOT NULL CHECK (json_valid(detail))
);
CREATE INDEX issue_subject ON issue(subject, kind);

-- 원문에 이름으로만 적혔거나 적힌 식별자로 제품을 정할 수 없는 제품. 규칙이나 대응표로 이어진 뒤에도 남긴다
CREATE TABLE named_product (
  name_key TEXT NOT NULL,
  vendor_key TEXT NOT NULL,  -- 공급자 이름이 없으면 ''
  record INTEGER NOT NULL REFERENCES record,
  PRIMARY KEY (name_key, vendor_key, record)
) WITHOUT ROWID;

CREATE TABLE name_index (
  key TEXT NOT NULL,
  entity INTEGER NOT NULL REFERENCES entity,
  PRIMARY KEY (key, entity)
) WITHOUT ROWID;

CREATE VIRTUAL TABLE name_fts USING fts5(key, entity UNINDEXED, tokenize='trigram');
