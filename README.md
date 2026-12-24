# koda-vuln-data

KODA가 쓰는 취약점 자료의 수집·정제 설계와 자료 명세서입니다. 맥미니의 작업 폴더는 `~/Documents/security-data`이고, 받은 원본도 이 폴더에 저장하지만 git에는 올리지 않습니다.

- 설계: [vulnerability-knowledge-design-ko.md](vulnerability-knowledge-design-ko.md) (초안 5.14)
- 자료 명세서: [vulnerability-data-spec-ko.md](vulnerability-data-spec-ko.md). Tracker는 이 문서를 보고 구현합니다
- 기계가 읽는 정의: [schema/knowledge.sql](schema/knowledge.sql), [schema/claim-value.schema.json](schema/claim-value.schema.json), [sources.json](sources.json)
- 양자내성암호 적용 대상: [pqc-application-scope-ko.md](pqc-application-scope-ko.md)
- KISA에 보낼 문의문 초안: [kisa-inquiry-ko.md](kisa-inquiry-ko.md)
- 온톨로지 조사와 설계 반영안: [ontology-research-ko.md](ontology-research-ko.md)
- 수집기: [collect.py](collect.py), 시험: [test_collect.py](test_collect.py). 명세서 조회식과 스키마 시험: [test_schema.py](test_schema.py). 표준 라이브러리만 씁니다(Python 3.11 이상)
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
| `python3 collect.py --backup 폴더` | 다른 디스크에 백업. 일주일에 한 번 |
| `python3 -m unittest` | 수집기와 스키마 시험(네트워크를 쓰지 않음) |

- 종료 코드는 0 성공, 1 실패하거나 오래된 출처 또는 손상된 원본이 있음, 2 실행하지 못함입니다.
- 한 출처가 실패해도 나머지는 계속하고, 실패한 출처의 이전 원본은 그대로 남습니다. 사유는 `state/log.jsonl`에 있습니다.
- `sources.json`, `curation/`, `collect.py`에 커밋하지 않은 변경이 있으면 수집하지 않습니다.
- 출처가 정당하게 CVE를 빼거나 건수를 줄여 검사에 걸리면, 원인을 확인하고 `curation/`에 적어 커밋한 뒤 다시 실행합니다(설계서 9.5절).

## 백업과 복원

외장 디스크 `T9`를 연결하고 일주일에 한 번 실행합니다. 마지막 백업이 7일을 넘으면 `--status`에 "오래됨"으로 나옵니다(종료 코드는 바뀌지 않음). 끝나면 디스크를 Finder에서 추출한 뒤 분리합니다.

```bash
python3 collect.py --backup /Volumes/T9/koda-vuln-data-backup
```

새 원본만 더하고, 전에 백업한 것은 지우거나 덮어쓰지 않습니다. 실행할 때마다 백업한 원본을 모두 다시 읽어 해시를 확인합니다. `snapshots/`의 묶음은 만들 때만 확인합니다. 결과에 `missing`이나 `problems`가 있으면 끝난 백업으로 치지 않습니다. `--verify`와 수집을 차례로 실행한 뒤 다시 백업합니다. KISA 본문이 들어 있으므로 이 디스크를 다른 사람에게 건네지 않습니다(설계서 5.2절).

복원할 때는 이 저장소를 빈 폴더에 새로 받아 그 안에서 차례로 실행합니다. `<시각>`은 `snapshots/`에서 가장 최근 것을 씁니다. 분기에 한 번 이 순서로 복원을 시험합니다.

1. 수집 기록을 풉니다.

   ```bash
   tar -xzf /Volumes/T9/koda-vuln-data-backup/snapshots/<시각>.tar.gz
   ```

2. 그 기록이 가리키는 원본만 가져옵니다. 백업에는 지난 원본이 계속 쌓이므로 전부 복사하지 않습니다.

   ```bash
   python3 -c "import collect; s = collect.Store(collect.ROOT); print(*(f'objects/{x[:2]}/{x}' for x in s.referenced(s.runs())), sep='\n')" | rsync -a --files-from=- /Volumes/T9/koda-vuln-data-backup/raw raw
   ```

3. 전체를 점검합니다. `bad`, `missing`, `problems`가 비어 있고 `unreferenced`가 0이어야 합니다.

   ```bash
   python3 collect.py --verify
   ```

## 폴더 구조

| 경로 | 내용 | 상태 |
|------|------|------|
| `kisa/` | 기존 수집기가 받은 KISA 공지 본문 추출본 | 있음(69MB). 새 수집기는 전체 페이지를 `raw/`에 따로 받음 |
| `nvd/` `grype-db/` `tools/` `assets/` | 기존 수집기 저장본 | 없음 |
| `sources.json` | 출처 12개의 주소, 검사, 첫 수집 기준 건수, 이용조건 | 있음 |
| `schema/` | 테이블 정의와 주장 형식 | 있음 |
| `raw/` | 받은 원본(내용 주소)과 git 작업 위치 | 있음. 설계서 6.1절 |
| `state/` | 출처별 성공 기록, KISA 글별 상태, 실행 기록 | 있음. 설계서 6.1절 |
| `curation/` | 국산 제품 대응표와 허용 기록 | 아직 없음(필요할 때 만듦). 설계서 9.5절, 10.4절 |
| `build/` | `knowledge.db`, `build-manifest.json` | 설계서 10절, 구현 전 |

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
- **구현:** 수집기(1단계)는 구현했고 출처 12개를 모두 실제로 받았습니다. 받은 자료를 `knowledge.db`로 만드는 빌더(2~3단계)와 조회 명령은 아직 없습니다.
- **백업:** 외장 디스크 `T9`에 첫 백업을 하고 복원까지 확인했습니다(2026-12-24).
- **기다리는 것:** KISA에 이용조건과 첨부 받는 방법을 문의합니다. 문의문은 아직 보내지 않았습니다(설계서 12절 9·10번).
- **환경:** 디스크 여유 약 45GB, Python SQLite 3.54.1(FTS5 trigram 사용 가능). `grype`는 설치돼 있지 않습니다.
- **git에 올리지 않는 것:** 받은 원본 전체(`.gitignore`). KISA는 이용조건을 확인하지 못해 본문을 다시 배포하지 않습니다.
