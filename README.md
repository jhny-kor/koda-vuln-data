# koda-vuln-data

KODA가 쓰는 취약점 자료의 수집·정제 설계와 자료 명세서입니다. 맥미니의 작업 폴더는 `~/Documents/security-data`이고, 받은 원본도 이 폴더에 저장하지만 git에는 올리지 않습니다.

- 설계: [vulnerability-knowledge-design-ko.md](vulnerability-knowledge-design-ko.md) (초안 5.25)
- 자료 명세서: [vulnerability-data-spec-ko.md](vulnerability-data-spec-ko.md). Tracker는 이 문서를 보고 구현합니다
- 기계가 읽는 정의: [schema/knowledge.sql](schema/knowledge.sql), [schema/claim-value.schema.json](schema/claim-value.schema.json), [sources.json](sources.json)
- 양자내성암호 적용 대상: [pqc-application-scope-ko.md](pqc-application-scope-ko.md)
- KISA에 보낼 문의문 초안: [kisa-inquiry-ko.md](kisa-inquiry-ko.md)
- 온톨로지 조사와 설계 반영안: [ontology-research-ko.md](ontology-research-ko.md)
- 수집기: [collect.py](collect.py). 버전 비교기: [knowledge_versions.py](knowledge_versions.py). 정규화: [knowledge_normalize.py](knowledge_normalize.py). 빌더: [knowledge_build.py](knowledge_build.py). 조회 명령: [knowledge_query.py](knowledge_query.py). 반입 파일과 서명: [knowledge_package.py](knowledge_package.py). 시험은 파일마다 `test_*.py`입니다. 표준 라이브러리만 씁니다(Python 3.11 이상)
- 기존 수집기: KODA SBOM Tracker 저장소(`~/Documents/security-sbom-dependecy`)의 `scripts/collect-unified-data.py`, `vuln-db/collect-windows-vulnerability-data.py`. Tracker가 지금 쓰는 자료는 아직 이쪽이 만듭니다

## 수집하기

```bash
python3 collect.py
```

출처 12개를 차례로 받아 검사하고, 통과한 것만 `raw/`와 `state/`에 기록합니다. 처음에는 KISA 전체 페이지 때문에 약 35분, 다음부터는 바뀐 것만 받습니다. 20시간 안에 성공한 출처는 건너뜁니다.

| 명령 | 하는 일 |
|---|---|
| `python3 collect.py kev kisa` | 적은 출처만 수집 |
| `python3 collect.py --force` | 20시간이 지나지 않아도 수집 |
| `python3 collect.py --status` | 출처별 기준일, 오래됨 여부, 마지막 실패 사유, 마지막 명령이 시작되지 못한 사유 |
| `python3 collect.py --verify` | 보관 중인 원본 전체의 해시 점검. 한 달에 한 번. 손상된 원본은 `raw/quarantine/objects/`로 옮기고 깨진 git 작업 저장소도 그곳으로 옮김. 다음 수집이 다시 받음 |
| `python3 -m unittest` | 전체 시험(네트워크를 쓰지 않음) |

- 종료 코드는 0 성공, 1 실패하거나 오래된 출처 또는 손상된 원본이 있음, 2 실행하지 못함입니다.
- 한 출처가 실패해도 나머지는 계속하고, 실패한 출처의 이전 원본은 그대로 남습니다. 사유는 `state/log.jsonl`에 있습니다.
- `sources.json`, `curation/`, `collect.py`에 커밋하지 않은 변경이 있으면 수집하지 않습니다.
- 출처가 정당하게 CVE를 빼거나 건수를 줄여 검사에 걸리면, 원인을 확인하고 `curation/`에 적어 커밋한 뒤 다시 실행합니다(설계서 9.5절).

## 자료 만들기

```bash
python3 knowledge_build.py
```

마지막으로 성공한 수집분으로 `build/<빌드 ID>/`에 `knowledge.db`와 매니페스트, 검사 보고서를 만듭니다. 맥미니에서 약 2~5분, 메모리는 많아야 약 12GB, 디스크는 8GB 넘게 남아 있어야 합니다. 코드나 설정에 커밋하지 않은 변경이 있거나, 필수 출처가 오래됐거나, 검사에 하나라도 걸리면 만들지 않습니다. 이때 보고서는 `build/failed-<빌드 ID>.json`에 남습니다.

`python3 knowledge_build.py --rebuild <빌드 ID>`는 조건을 바꿔 다시 만들어 논리 해시가 같은지 확인합니다. 빌드 폴더는 자동으로 지워지지 않습니다. 필요 없으면 폴더를 지우면 되고, 그 빌드가 읽은 원본은 다음 수집 뒤에 정리됩니다.

## 조회하기

```bash
python3 knowledge_query.py build/<빌드 ID> CVE-2021-44228
```

| 넣는 것 | 예 |
|---|---|
| CVE, GHSA, GO, RUSTSEC, DSA, KISA 공지, CWE, CAPEC 번호 | `CVE-2021-44228`, `KISA-B0000133-73340` |
| 패키지(PURL). 버전이 있으면 취약점마다 판정 | `pkg:npm/brace-expansion@2.1.7`, `'pkg:deb/debian/apt@2.6.1?distro=debian-12'` |
| 제품 이름의 일부 | `한컴`, `'Apache HTTP Server'` |

여러 개를 한 번에 넣을 수 있고, `--json`을 붙이면 원본 파일의 해시와 위치까지 모두 나옵니다. 종료 코드는 0 모두 찾음, 1 찾지 못한 것이 있음, 2 열지 못했거나 잘못된 입력입니다. "자료에 없음"은 "영향 없음"이라는 뜻이 아닙니다.

## 반입 파일 만들기

```bash
python3 knowledge_package.py make <빌드 ID> <KEY_ID> <키 폴더>
```

빌드 하나를 7z로 묶고 RSA-3072와 ML-DSA-87로 서명해 `packages/`에 `.sha256`과 함께 남깁니다. 약 1분 30초 걸리고, 만든 파일의 서명과 해시를 다시 확인한 뒤에만 남깁니다. `--rebuild`로 비교한 기록이 없는 빌드는 서명하지 않습니다. 파일은 서명한 날부터 90일 동안 반입할 수 있습니다.

| 명령 | 하는 일 |
|---|---|
| `python3 knowledge_package.py keys <KEY_ID> <폴더>` | 키 두 쌍을 만듦. 저장소 안에는 만들지 않음 |
| `python3 knowledge_package.py check <파일> <공개키 폴더>` | 서명 두 개, 만료일, 파일 해시를 확인. 압축을 디스크에 풀지 않으며 약 13초. 안에 든 파일만 보증하므로, 옮기다가 파일이 손상됐는지는 그 파일이 있는 폴더에서 `shasum -a 256 -c <파일 이름>.sha256`으로 봄 |

- **시험용 키:** KEY_ID를 `test-`로 시작하면 암호 없이 만들고, 반입 파일 이름 끝에 `-test`가 붙습니다. 운영 Tracker에는 시험용 공개키를 등록하지 않습니다.
- **실제 키:** 암호가 있어야 합니다. 매체를 잃어버렸을 때 키를 지키는 것은 암호뿐이므로 20자 이상으로 길게 정합니다. 암호는 `openssl`이 터미널에서 묻습니다(만들 때 키마다 두 번, 서명할 때 키마다 한 번). 키는 이동식 매체에 두고, "서명함"이 나오면 매체를 분리해도 됩니다.
- **Tracker에 올리기:** 지식 자료 반입이 든 Tracker가 필요하고, 그 Tracker의 `koda_tracker/knowledge_keys/`에 이 키의 공개키 두 개가 있어야 합니다. 실제 키 `20261225`의 공개키는 2026-12-25에 넣었습니다. 그 전의 Tracker는 모든 파일을 거부합니다.

## 폴더 구조

| 경로 | 내용 | 상태 |
|------|------|------|
| `kisa/` | 기존 수집기가 받은 KISA 공지 본문 추출본 | 있음(69MB). 새 수집기는 전체 페이지를 `raw/`에 따로 받음 |
| `nvd/` `grype-db/` `tools/` `assets/` | 기존 수집기 저장본 | 없음 |
| `sources.json` | 출처 12개의 주소, 검사, 첫 수집 기준 건수, 이용조건 | 있음 |
| `schema/` | 테이블 정의, 주장 형식, 비교기 시험 자료 | 있음 |
| `raw/` | 받은 원본(내용 주소)과 git 작업 위치 | 있음. 설계서 6.1절 |
| `state/` | 출처별 성공 기록, KISA 글별 상태, 실행 기록 | 있음. 설계서 6.1절 |
| `curation/` | 국산 제품 대응표(`products.json`)와 허용 기록 | 대응표 15개 항목 있음(2026-12-24 사람이 검토함). 허용 기록은 필요할 때 만듦. 설계서 9.5절, 10.4절 |
| `build/` | 빌드마다 `knowledge.db`, `build-manifest.json`, `validation-report.json`, `quarantined-ids.json` | 있음. 설계서 10절 |
| `packages/` | 서명한 반입 파일과 `.sha256` | 비어 있음(시험용으로 만든 것은 지움). 설계서 11.1절 |

## 현재 상태 (2026-12-24)

- **수집한 자료:** 전체 약 1.5GB.

  | 출처 | 건수 | 출처 | 건수 |
  |---|---|---|---|
  | CVE(cvelistV5) | 452,778 | GHSA(검토됨) | 38,829 |
  | NVD | 452,934 | Go vulndb | 4,999(검토됨 1,373) |
  | KEV | 1,863 | RustSec | 1,689 |
  | EPSS | 433,425 | CWE | 985 |
  | KISA(두 게시판) | 2,882 | CAPEC | 615 |
  | Debian OVAL(12, 13) | 138,406(DSA 1,536) | Alpine secdb(3.22~3.25) | 45,518 |

  KISA는 사이트의 총 게시물 수와 같습니다. 첨부 106개는 이름만 기록했습니다.
- **구현:** 수집기, 비교기, 정규화, 빌더, 조회 명령(1~3단계)을 구현했고, 출처 12개 전체로 `knowledge.db`를 만들어 확인했습니다(주장 7,253,103건, 4.9GB, 설계서 10.8절). 국산 제품 대응표도 넣었습니다(설계서 10.4절). 4단계는 반입 파일을 만들고 서명하는 명령과 Tracker의 반입·되돌리기와 관리 화면, 취약점 근거 화면, 검색 화면까지 구현했습니다(설계서 10.5절, 11.1~11.5절). 실제 서명 키(`20261225`)를 만들어 Tracker에 등록했습니다. 남은 것은 통합 파일에 함께 넣기와 이전 반입본과의 비교입니다.
- **백업:** 하지 않습니다(2026-12-24 결정, 설계서 6.7절).
- **기다리는 것:** KISA에 이용조건과 첨부 받는 방법을 문의합니다. 문의문은 아직 보내지 않았습니다(설계서 12절 9·10번).
- **환경:** 디스크 여유 약 49GB(빌드 하나가 약 5GB를 차지함), Python SQLite 3.54.1(FTS5 trigram 사용 가능). `grype`는 설치돼 있지 않습니다.
- **git에 올리지 않는 것:** 받은 원본 전체(`.gitignore`). KISA는 이용조건을 확인하지 못해 본문을 다시 배포하지 않습니다.
