# koda-vuln-data

KODA가 쓰는 취약점 자료의 수집·정제 설계와 자료 명세서입니다. 맥미니의 작업 폴더는 `~/Documents/security-data`이고, 받은 원본도 이 폴더에 저장하지만 git에는 올리지 않습니다.

- 설계: [vulnerability-knowledge-design-ko.md](vulnerability-knowledge-design-ko.md) (초안 5.6)
- 자료 명세서: [vulnerability-data-spec-ko.md](vulnerability-data-spec-ko.md). Tracker는 이 문서를 보고 구현합니다
- 기계가 읽는 정의: [schema/knowledge.sql](schema/knowledge.sql), [schema/claim-value.schema.json](schema/claim-value.schema.json), [sources.json](sources.json)
- 양자내성암호 적용 대상: [pqc-application-scope-ko.md](pqc-application-scope-ko.md)
- 온톨로지 조사와 설계 반영안: [ontology-research-ko.md](ontology-research-ko.md)
- 수집기 코드: KODA SBOM Tracker 저장소(`~/Documents/security-sbom-dependecy`)의 `scripts/collect-unified-data.py`, `vuln-db/collect-windows-vulnerability-data.py`
- 수집기가 이 폴더를 기본 저장 위치로 씁니다. 하위 폴더는 수집기가 처음 실행될 때 만듭니다.

## 폴더 구조

| 경로 | 내용 | 상태 |
|------|------|------|
| `kisa/` | 기존 수집기가 받은 KISA 공지 본문 추출본 | 있음(69MB). 새 수집기의 첫 실행에서 전체 페이지로 다시 받음 |
| `nvd/` `grype-db/` `tools/` `assets/` | 기존 수집기 저장본 | 없음 |
| `sources.json` | 출처 10개의 주소, 검사, 첫 수집 기준 건수, 이용조건 | 있음. 이 값을 읽는 수집기는 구현 전 |
| `schema/` | 테이블 정의와 주장 형식 | 있음 |
| `state/` `raw/` | 새 출처 원본과 출처별 상태 | 설계서 6절, 구현 전 |
| `curation/` | 국산 제품 대응표와 허용 기록 | 설계서 8절, 구현 전 |
| `build/` | `knowledge.db`, `build-manifest.json` | 설계서 10절, 구현 전 |

## 현재 상태 (2026-12-23)

- **수집한 자료:** KISA 보안공지 2,703건, 취약점 정보 179건. 사이트의 총 게시물 수와 같습니다(본문만 저장, 첨부 제외).
- **설계:** 데이터 수집에 필요한 설계와 실측을 마쳤습니다. 새 수집기와 빌더는 아직 구현하지 않았습니다.
- **정할 것:** KISA 첨부 받는 방법, KISA 이용조건 문의, 백업 위치(설계서 12절 9~11번).
- **환경:** 디스크 여유 약 55GB, Python SQLite 3.54.1(FTS5 trigram 사용 가능). `grype`는 설치돼 있지 않습니다.
- **git에 올리지 않는 것:** 받은 원본 전체(`.gitignore`). KISA는 이용조건을 확인하지 못해 본문을 다시 배포하지 않습니다.
