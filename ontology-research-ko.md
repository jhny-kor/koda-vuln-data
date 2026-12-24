# 취약점 온톨로지 조사와 설계 반영안 (2026-12-20)

[설계 문서](vulnerability-knowledge-design-ko.md)를 기존 표준·오픈소스 사례와 대조했습니다. 조사는 세 갈래로 나눴습니다.

1. 표준·온톨로지: SPDX 3, CycloneDX, STIX, UCO, CSAF·OpenVEX, CVE 5, OSV, 학술 지식그래프
2. 같은 일을 하는 집계 시스템: GUAC, VulnerableCode, osv.dev, Grype DB v6, Trivy DB, Dependency-Track, OpenCTI
3. 식별자·버전 범위 규격: purl, vers, CPE·NVD, 버전 비교 규칙, 국산 제품 식별

출처 링크는 맨 끝에 있습니다. 직접 확인한 항목은 [확인]으로 표시했습니다.

## 1. 결론

- **그대로 가져다 쓸 온톨로지는 없습니다.**
  - 관리가 계속되면서 버전 범위, VEX, 출처를 모두 표현하는 것은 SPDX 3, CycloneDX, CSAF, CVE 5·OSV뿐입니다.
  - 이 넷은 모두 문서를 교환하는 형식이지, 여러 출처를 합치는 저장 모델이 아닙니다.
  - 학술 지식그래프는 갱신이 끊겼습니다: SEPSES는 2024-11, BRON에는 출처와 범위가 없고, NIST Vulntology는 저장소가 보관 처리됐습니다.
  - UCO에는 취약점 클래스가 없습니다.
- **지금 설계한 엔터티·별칭·주장 구조가 맞는 방향입니다.**
  - 표준에서는 용어와 의미를 빌려 쓰고, SPDX 3·CycloneDX·OpenVEX·CSAF는 내보내기 형식으로 씁니다.
  - CycloneDX 2.0도 "주장마다 근거와 주장한 주체를 둔다"는 같은 방향을 발표했습니다(아직 미출시).
- **Grype DB는 GHSA·OSV의 1차 자료로 쓸 수 없습니다(9절 1번 결정).** Anchore가 원본을 바꿔서 넣기 때문입니다(4절). GHSA는 `github/advisory-database`를 직접 받아야 합니다.

## 2. 설계에 반영할 사항

### 2.1 별칭: 주장 단위로 저장하고, 묶음은 다시 계산

- **원천 사례:** Dependency-Track ADR-014(2026-02 채택). 출처가 없는 별칭 표는 원본이 정정해도 잘못된 연결을 지울 수 없다는 문제를 해결하려고 만든 구조입니다.
- **반영안:**
  - `alias_assertion(asserter, subject_id, object_id, source_record_id)`를 원본으로 둡니다.
  - 묶음(`alias_group`)은 이 주장들로 매번 다시 계산합니다.
  - 묶음 ID는 구성원을 정렬한 해시로 정해 결정적으로 만듭니다.
- **안전장치:** osv.dev도 별칭을 추이적으로 닫다가 잘못 합쳐지는 일을 막으려고 아래 장치를 둡니다. 같은 것을 둡니다.
  - 별칭이 5개를 넘는 레코드는 제외합니다.
  - 구성원이 32개를 넘는 묶음은 삭제합니다.
  - 허용·거부 목록을 둡니다.
  - 철회된 레코드는 묶음 계산에서 뺍니다.
  - 기준을 넘는 묶음은 합치지 않고 충돌 보고로 돌립니다.
- **관계 의미는 OSV를 따릅니다.**
  - `aliases`: 같은 취약점입니다. 대칭이고 추이적입니다.
  - `upstream`: 배포판 권고가 원 CVE를 가리킬 때 씁니다. 방향이 있습니다.
  - `related`: 추이적이지 않습니다.
  - Trivy처럼 `upstream`을 별칭으로 합치면 OSV 규격 위반입니다.
- **대표 ID 순서 보완:** "OSV"는 ID 종류가 아니라 형식입니다. PYSEC, RUSTSEC, GO, ALSA 같은 접두사별 순위표와 동순위일 때의 결정 규칙(사전순)을 명시합니다.
- **REJECTED CVE:** NVD 설명문의 "duplicate of CVE-X"를 파싱해 별칭으로 만들지 않습니다. 철회 상태로만 둡니다.

### 2.2 주장: 원문 그대로인지, 계산한 것인지 구분

- **원천 사례:** VulnerableCode는 가져오기(importer)와 보강(improver)을 나눕니다. 계산으로 만든 필드에는 "원 권고의 일부가 아님"이라고 표시합니다.
- **반영안:**
  - L1 레코드에 `source_record_id`, `raw_sha256`, `content_hash`를 둡니다. `content_hash`에서 날짜처럼 자주 바뀌는 필드는 뺍니다.
  - L2 주장에는 `assertion_kind`를 붙입니다. 값은 `asserted`(원문 그대로) 또는 `derived`(KODA가 계산)입니다.
- **신뢰도 표시 교체:** 지금의 `confidence`(exact/conditional/text/manual)를 근거 종류 열거값으로 바꿉니다. 예: `cna_asserted`, `adp_asserted`, `vendor_vex`, `nvd_enriched`, `derived_by_rule`, `manual_map`.
  - STIX의 0–100 같은 숫자 신뢰도는 정확한 자료만 쓴다는 기준과 맞지 않으므로 쓰지 않습니다.
- **출처는 컨테이너 단위로 둡니다.** CVE 5 레코드 하나 안에서도 CNA 컨테이너와 ADP 컨테이너(CISA 등)는 주장한 주체가 다릅니다. NVD 보강은 SPDX 용어로 `republishedBy`입니다.

### 2.3 버전 범위: 원문 보존 + 구조화 + vers는 직렬화용

- **vers를 내부 형식으로 쓰지 않습니다.**
  - 아직 독립 표준이 아니고 ECMA-428 부속서로만 들어가 있습니다.
  - `generic` 체계가 정의되지 않았습니다.
  - unknown 상태, defaultStatus, GIT 범위, fixed와 last_affected의 구분, 출처를 담지 못합니다.
  - 대신 중복 제거·해시용 정규 문자열과 내보내기 형식으로만 씁니다.
- **범위 레코드 수정:**
  - `lastAffected` 필드 대신 `upperKind ∈ {fixed, last_affected, lessThan, lessThanOrEqual}`로 바꿉니다. "고쳐진 버전"과 "마지막으로 영향받은 버전"은 의미가 다릅니다.
  - CVE 5를 따라 `status`(affected/unaffected/unknown)와 제품별 `defaultStatus`를 추가합니다. 이렇게 하면 "x.y.z에서 수정, 이전 버전은 모름"을 하한을 지어내지 않고 저장할 수 있습니다.
  - 원문 범위(OSV 이벤트, GHSA 범위 문자열, NVD versionStart/End, CVE `changes`)는 그대로 보존하고, 해석 결과에 `parse_status`를 둡니다.
  - 해석하지 못한 범위를 "전체 버전"으로 넓히지 않습니다. Dependency-Track의 JVN 처리는 그렇게 하지만, 우리 기준에서는 거부합니다.
- **비교 체계 판정:**
  - CVE `versionType` 값은 아래 허용 목록으로만 체계에 연결합니다.
    - `semver` → semver
    - `maven` → maven
    - `python` → pypi
    - `rpm` → rpm
    - `dpkg` → deb
    - `git` → 저장만 하고 평가하지 않음
  - 나머지는 정확한 `versions[]`만 자동으로 맞추고, 범위는 사람 검토로 보냅니다.
  - CNA가 쓴 versionType 값은 415종이고, 그중 49%가 `custom`입니다.
  - NVD CPE 범위에는 비교 체계가 적혀 있지 않습니다. 검토된 대응표로 체계가 정해진 제품에만 평가합니다.
- **비교기 구현:**
  - 표준 라이브러리만 쓰는 원칙은 유지하고, 규격 문서와 원 프로젝트 시험 벡터로 검증합니다.
    - dpkg: Debian Policy 5.6.12
    - rpm: rpm-version(7)의 `~`, `^` 규칙
    - apk: apk-package(5)
    - Maven: ComparableVersion. Maven 버전마다 결과가 달라 기준 버전 하나를 고정합니다.
  - PEP 440은 규격대로 직접 구현합니다([knowledge_versions.py](knowledge_versions.py)). `packaging`의 `SpecifierSet`은 쓰지 않습니다. `<2.0`이 `2.0rc1`을 빼먹기 때문입니다.
  - `python-debian`은 GPL이라 쓰지 않습니다.
  - univers는 개발·CI에서 결과를 대조하는 용도로만 씁니다.
- **국산 제품:** 대응표의 제품마다 검토된 버전 문법을 둡니다. 예를 들어 "V1.0.3 build 12"를 순서 있는 값으로 바꾸는 정규식과, 그 순서의 근거가 되는 공급자 문서를 함께 적습니다. 문법이 없으면 정확히 같은 버전만 일치로 봅니다.

### 2.4 제품 식별자

- **purl 정규화:** purl 규격 저장소의 `types/*.json`과 `tests/` 시험 자료를 기준으로 합니다. 참조 라이브러리(packageurl-python)는 규격과 다르게 동작하는 부분이 있습니다(npm 이름을 소문자로 바꾸는 것 등).
- **`distro` 수정:** (2026-12-24 바뀜: Debian·Alpine 자료를 받으면서 deb·apk 제품 ID에는 `distro`를 넣습니다. 명세서 4절) `distro` 한정자를 제품 ID에 넣지 않습니다. 규격에 값이 정의돼 있지 않고 Red Hat도 쓰지 않습니다. 배포판 정보는 따로 두고 OSV 생태계 문자열(`Debian:12`, `Ubuntu:22.04:LTS`)로 정규화합니다. 기존 설계 6.4의 "distro 보존"을 고칩니다.
- **epoch 위치:** rpm은 `epoch` 한정자, deb는 버전 안에 있습니다. 버전을 뗄 때 둘 다 처리합니다.
- **CPE↔purl 연결:** 권위 있는 대응 자료는 없습니다. 아래 두 가지만 자동 연결로 인정합니다(초안 5 검토에서 Red Hat `repository-to-cpe.json`은 저장소→제품 흐름 대응이라 제외).
  - 한 CVE 5 `affected[]` 원소 안에 CPE와 purl이 함께 있는 경우(CVE 5.2 `packageURL` + `cpes`)
  - KODA 대응표 (GHSA의 purl과 같은 CVE의 CPE를 잇는 것은 추론이라 제외. 2026-12-24에 더한 `KISA-PRODUCT`는 같은 CVE의 CPE와 이름의 낱말이 모두 맞을 때만 이으며 판정에는 쓰지 않음. 설계서 10.4절)
  - SCANOSS purl2cpe는 대응표 후보 제안에만 씁니다.

### 2.5 NVD 의존도 조정 [확인]

- **NVD는 2026-04-15부터 위험 기반으로 보강합니다.** 우선 대상은 KEV, 연방정부 사용 소프트웨어, EO 14028 핵심 소프트웨어입니다. 2026-03-01 이전 게시분 중 대기 중이던 것은 "Not Scheduled"로 옮겼습니다. CNA가 점수를 준 경우 NVD 자체 점수는 따로 내지 않습니다.
- **2026-06-17부터 NVD 피드에 CVE 레코드의 `affected` 정보가 함께 들어갑니다.**
- **반영안:** 범위의 1차 출처를 CNA `affected`로 하고, NVD configurations는 보조로 둡니다. 새 CVE 대부분은 configurations가 없을 것이므로 "configurations 없음"을 "영향 없음"으로 해석하지 않습니다(설계 7.3 원칙 재확인).
- **CPE 출처:** CISA Vulnrichment는 2024-12-10부터 CPE를 넣지 않습니다. CPE 출처로 쓰지 않습니다.
- **상태 분리:** CVE 목록 상태(PUBLISHED/REJECTED)와 NVD 분석 상태(Analyzed/Not Scheduled 등)를 따로 둡니다.

### 2.6 술어 이름과 상태 값 (내보내기 대응)

- **술어 이름:** SPDX 3 관계 이름을 따르면 내보낼 때 1:1로 대응합니다.
  - 제품 단위 VEX: `affects` / `doesNotAffect` / `fixedIn` / `underInvestigationFor`
  - 점수: `hasAssessmentFor`(cvss·epss·exploit_catalog·ssvc)
  - 재게시: `republishedBy`
- **상태 값은 두 종류를 섞지 않습니다.**
  - 범위 상태: affected/unaffected/unknown (CVE 5, OSV)
  - VEX 상태: not_affected/affected/fixed/under_investigation (OpenVEX, CSAF, SPDX). 판단 사유는 이 셋이 함께 쓰는 5개 값을 씁니다.
- **CWE·CAPEC:**
  - CVE→CAPEC은 CNA가 `impacts[].capecId`로 준 것만 씁니다.
  - CWE를 거쳐 CVE→CAPEC을 추론하지 않습니다. BRON 같은 그래프는 이렇게 추론합니다.
  - 꼭 보여 줘야 하면 `derived`로 표시합니다.
- **점수:** 합치지 않고 출처·벡터·버전과 함께 저장합니다. EPSS는 모델 확률이므로 모델 기준일과 함께 둡니다.

### 2.7 충돌 보고와 빌드 기록

- **충돌 보고:** VulnerableCode의 ToDo 방식을 따라 충돌을 유형별로 기록합니다.
  - 유형: 영향 범위 충돌, CVSS 충돌, CWE 충돌, 영향 정보 없음
  - 보고 ID는 `hash(유형, 정렬한 구성원 content_hash)`로 정해 재빌드해도 같게 합니다.
- **빌드 기록:** Grype DB의 `providers.input_digest`와 `Modifications[]`처럼 다음 두 가지를 매니페스트에 기록합니다.
  - 출처별 입력 해시
  - KODA가 만든 모든 파생 변경
- **라이선스:** 레코드마다 라이선스·출처 표시 필드를 둡니다. 출처마다 조건이 다릅니다. 예를 들어 osv.dev 안에서도 NVD 변환분은 CC-BY, Ubuntu·Alpine은 CC-BY-SA, Chainguard는 비상업 조건입니다.

## 3. 도입하지 않는 것

| 대상 | 이유 |
|---|---|
| RDF 저장소, OWL 추론 | 주장마다 출처를 붙이는 표현(reification)이 RDF 1.2에서 아직 후보 단계입니다. SQLite 주장 표로 충분하고, 필요하면 내보낼 때 바꿉니다 |
| STIX 2.1을 내부 모델로 | 버전 범위와 VEX가 없고 신뢰도가 주관적입니다. 위협정보 플랫폼과 연동할 때 내보내기로만 씁니다 |
| UCO/CASE, D3FEND | UCO는 포렌식용이라 취약점 클래스가 없습니다. D3FEND는 방어 기법 그래프라 지금 범위가 아닙니다 |
| SEPSES, BRON, VulKG, NIST Vulntology | 갱신 중단, 보관 처리, 또는 NLP로 추출한 자료입니다 |
| 출시 전 규격 (CycloneDX 2.0, SPDX 3.1 RC, CSAF 2.1 최종) | 2027년 초에 다시 확인합니다 |
| osv.dev 덤프를 원본으로 | 별칭을 다시 계산해 덮어쓰고(묶음이 32개를 넘으면 비움), `modified`를 갱신하고, 버전 목록을 채워 넣습니다. 쓰더라도 해당 필드의 주장 주체는 `osv.dev`로 둡니다 |
| OpenSSF 악성 패키지 | 자동 탐지 오탐 157건 철회 이력이 있습니다 (이전 검토) |

## 4. Grype DB v6를 1차 자료로 쓰지 않는 근거

이 맥의 Grype DB(2026-10-10 빌드, 스키마 6.1.10)를 직접 조회해 확인했습니다 [확인].

- **출처별 레코드:** NVD 403,692건, GitHub 161,289건, Debian 126,200건, Ubuntu 78,711건.
- **NVD 상태:** 상태가 비어 있는 행 58,645건. REJECTED 18,459건은 모두 `withdrawn_date`가 비어 있습니다.
- **GHSA:** CVE 별칭을 둘 이상 가진 GHSA는 0건입니다. 이 빌드에서는 "CVE 여러 개를 가진 GHSA" 규칙이 실제로는 걸리지 않습니다.

조사로 확인된 가공 내용(Anchore 저장소 코드 기준):

1. NVD에 커뮤니티 수정본(`anchore/nvd-data-overrides`)을 덮어씁니다.
2. NVD configurations의 AND 조건을 펼쳐 버립니다. 코드에 표현할 수 없다는 TODO가 있습니다.
3. Go 취약점 DB를 GHSA에 합칩니다. 별칭이 같으면 GHSA 범위를 쓰고 GO 레코드는 지웁니다. 원본 4,999건 중 약 1,000건만 남습니다.
4. GHSA는 요약만 넣고 CWE는 넣지 않으며, 범위 문자열을 다시 씁니다.
5. 수정일은 Anchore가 처음 관측한 날(`first-observed`)입니다.

용도는 둘로 한정합니다.
- 누락 대조: 우리가 빠뜨린 GHSA·CVE가 있는지 확인합니다.
- 배포판 권고→CVE 연결: 주장 주체를 `anchore-grype-db`로 표시하고 씁니다.

탐지는 지금처럼 Grype가 하고, `knowledge.db`는 보강만 하는 구조는 그대로입니다.

## 5. 남은 확인 사항

- cvelistV5에서 CVE 5.2 `packageURL`을 채운 레코드 수(실제 채택률)
- KrCERT/CC가 CNA로 발급한 CVE 레코드의 `affected` 품질. 국산 제품 범위의 1차 출처가 될 수 있습니다.
- JVN이 일본 제품에 CPE를 자체 부여하는지. JVN을 후보 출처로 넣을 때 필요합니다.
- KNVD의 구조화 필드. 조사 중 페이지가 404였습니다.

## 출처

- SPDX 3.0.1 Security: https://spdx.github.io/spdx-spec/v3.0.1/model/Security/Security/
- SPDX RelationshipType: https://spdx.github.io/spdx-spec/v3.0.1/model/Core/Vocabularies/RelationshipType/
- CycloneDX 1.7 스키마: https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.7.schema.json
- CycloneDX 2.0 발표: https://cyclonedx.org/news/cyclonedx-v2.0-coming-soon
- STIX 2.1: https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
- UCO: https://github.com/ucoProject/UCO
- SEPSES 변환기: https://github.com/sepses/cyber-kg-converter
- BRON: https://github.com/ALFA-group/BRON
- NIST Vulntology: https://github.com/usnistgov/vulntology
- D3FEND: https://github.com/d3fend/d3fend-ontology
- CSAF: https://github.com/oasis-tcs/csaf
- OpenVEX: https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md
- CVE 스키마: https://github.com/CVEProject/cve-schema
- OSV 스키마: https://ossf.github.io/osv-schema/
- RDF 1.2: https://www.w3.org/TR/rdf12-concepts/
- GUAC 온톨로지: https://docs.guac.sh/guac/guac-ontology-definition/
- VulnerableCode 모델: https://github.com/aboutcode-org/vulnerablecode/blob/main/vulnerabilities/models.py
- VulnerableCode 충돌 보고: https://github.com/aboutcode-org/vulnerablecode/blob/main/vulnerabilities/pipelines/v2_improvers/compute_advisory_todo.py
- osv.dev 별칭 계산: https://github.com/google/osv.dev/blob/master/go/cmd/relations/alias.go
- osv.dev FAQ: https://google.github.io/osv.dev/faq/
- Grype DB v6 모델: https://github.com/anchore/grype/blob/main/grype/db/v6/models.go
- Grype Go DB 병합: https://github.com/anchore/grype/blob/main/grype/db/v6/build/govulndb_merge.go
- Grype NVD 노드 처리: https://github.com/anchore/grype/blob/main/grype/db/v6/build/transformers/nvd/node.go
- grype-db 설정: https://github.com/anchore/grype-db/blob/main/.vunnel.yaml
- Trivy OSV 처리: https://github.com/aquasecurity/trivy-db/blob/main/pkg/vulnsrc/osv/osv.go
- Dependency-Track ADR-014: https://github.com/DependencyTrack/dependency-track/blob/main/docs/adr/014-new-alias-schema.md
- Dependency-Track ADR-039 (JVN): https://github.com/DependencyTrack/dependency-track/blob/main/docs/adr/039-jvn-vulnerability-data-source.md
- purl 규격(ECMA-427): https://www.ecma-international.org/publications-and-standards/standards/ecma-427/
- purl 유형 정의: https://github.com/package-url/purl-spec/tree/main/types
- vers(ECMA-428 부속서): https://ecma-tc54.github.io/ECMA-428/multipage/vers.html
- Red Hat purl 지침: https://redhatproductsecurity.github.io/security-data-guidelines/purl
- NVD 2026 운영 변경: https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth
- NVD 공지: https://www.nist.gov/itl/nvd
- CISA Vulnrichment: https://github.com/cisagov/vulnrichment
- CVE versionType 논의: https://github.com/CVEProject/Ideas/issues/44
- SCANOSS purl2cpe: https://github.com/scanoss/purl2cpe
- Debian Policy 버전 비교: https://www.debian.org/doc/debian-policy/ch-controlfields.html
- rpm 버전 비교: https://rpm-software-management.github.io/rpm/man/rpm-version.7
- PEP 440: https://packaging.python.org/en/latest/specifications/version-specifiers/
- Maven 버전 순서: https://maven.apache.org/pom.html
- CNA 목록: https://raw.githubusercontent.com/CVEProject/cve-website/dev/src/assets/data/CNAsList.json
