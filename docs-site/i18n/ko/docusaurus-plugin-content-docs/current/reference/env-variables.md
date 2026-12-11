---
id: env-variables
title: 환경 변수
description: BomLens Portal이 읽는 .env 키의 완전한 레퍼런스 — 기본값, 검증, 런타임 시멘틱.
sidebar_label: 환경 변수
sidebar_position: 2
---

# 환경 변수

포털은 설정을 `.env`에서 읽습니다. 번들된 `.env.example`이 지원되는 모든 키를 열거합니다. 설치 마법사(`scripts/install.sh`)가 필수 키를 강한 기본값으로 채워 주고 나머지는 필요에 따라 설정합니다.

:::note 대상 독자
배포를 튜닝하는 운영자. `.env` 파일과 Docker Compose의 변수 치환에 익숙해야 합니다.
:::

## 읽기 순서

1. 레포 루트의 `.env`를 `docker-compose`가 자동 로드합니다.
2. 백엔드 코드는 `os.getenv()`를 **런타임에** 호출하며, 모듈 import 시점에 읽지 않습니다. 이는 CLAUDE.md 규칙 #11. Compose는 컨테이너를 만들 때만 `.env`를 읽으므로, 값을 바꾼 뒤에는 `docker-compose up -d`로 설정이 바뀐 서비스를 다시 만들어야 합니다. `docker-compose restart`는 이전 값을 그대로 씁니다. 재빌드는 필요 없습니다.
3. Compose는 `docker-compose.yml`의 `${VAR}` 참조를 `docker-compose up` 시점에 `.env`에서 치환합니다.
4. `.env`의 키는 `docker-compose.yml`이 해당 서비스의 `environment`에 적어 둔 경우에만 컨테이너에 전달됩니다. compose는 파일 전체를 넘기지 않습니다. `.env.example`의 키는 모두 백엔드, 워커, beat에 전달되며, 다음 키만 의도적으로 제외합니다. compose가 직접 읽는 키(이미지 태그, 복제본 수, 큐, 호스트 경로, Traefik 설정), 이미지에 빌드 시점에 들어가는 빌드 정보(`TRUSTEDOSS_VERSION`, `TRUSTEDOSS_COMMIT`, `TRUSTEDOSS_BUILT_AT`, `CDXGEN_VERSION`, scancode 라이브러리 경로), 호스트 스크립트만 읽는 키(`BACKUP_RETENTION_DAYS`, `BACKUP_OFFSITE_*`), 데이터베이스 절에서 설명하는 DSN 구성 키와 `DATABASE_URL_OWNER`, 그리고 `docker-compose.dev.yml`만 전달하는 `RATELIMIT_DISABLED`입니다.
5. `docker-compose`를 실행하는 셸에 export된 값은 `.env`보다 우선합니다. 그래서 명령줄 도구용으로 export해 둔 개인 `GITHUB_TOKEN`이나 `GITLAB_TOKEN`이 포털에 전달되고, 포털은 그 토큰으로 풀 리퀘스트 코멘트를 게시합니다. 이 변수를 export하지 않은 셸에서 `docker-compose`를 실행하세요. 포털은 일반 이름을 먼저 읽으므로 `TRUSTEDOSS_GITHUB_TOKEN` / `TRUSTEDOSS_GITLAB_TOKEN`을 설정해도 해결되지 않습니다.

아래 모든 키는 `apps/backend/core/config.py`, `docker-compose.yml`, `scripts/*` 중 한 곳에서 읽습니다 — **읽는 위치** 컬럼에 표기되어 있습니다.

## 필수 키 {#required-keys}

다음 네 개는 반드시 존재해야 하며 비어 있어선 안 됩니다. 마법사가 설정합니다.

| 키 | 설정자 | 읽는 위치 | 비고 |
|---|---|---|---|
| `SECRET_KEY` | 마법사(`openssl rand -hex 32`) | `config.py` | JWT 서명 키 (HS256). 비-dev에서 최소 32자. 회전 시 모든 refresh token 무효. |
| `DATABASE_URL` | 마법사 | `config.py`, `docker-compose.yml` | `postgresql+asyncpg://user:pass@postgres:5432/trustedoss`. compose 서비스명 `postgres` 호스트 사용. |
| `CORS_ALLOWED_ORIGINS` | 마법사 | `config.py` | 콤마 분리. 프로덕션은 origin을 명시적으로 열거해야 하며 `allow_credentials=true`와 함께 `*` 사용 시 부팅에서 거부됩니다. |
| `DOMAIN` | 마법사 | `docker-compose.yml` | Traefik의 host-rule이 사용하는 호스트명. scheme과 path는 제거. |

## 애플리케이션

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `APP_ENV` | `dev` | `config.py` | `dev`, `staging`, 또는 `prod`. 일부 CORS / 로그 기본값에 영향. |
| `LOG_LEVEL` | `INFO` | `config.py` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |
| `LOG_MAX_SIZE` | `20m` | `docker-compose.yml` | 컨테이너 로그 파일이 회전하는 크기. |
| `LOG_MAX_FILE` | `5` | `docker-compose.yml` | 컨테이너마다 보관하는 회전 파일 수. 기본 크기와 합치면 서비스당 100 MB입니다. |
| `IMAGE_TAG` | `0.11.0` | `docker-compose.yml` | `ghcr.io/bomlens/bomlens-portal-backend`, `…/bomlens-portal-backend-worker`, `…/bomlens-portal-frontend`의 핀 태그. |
| `UVICORN_WORKERS` | `4` | `Dockerfile.prod`(uvicorn CLI), `config.py` | 백엔드 컨테이너가 띄우는 uvicorn 워커 프로세스 수. 값을 올리면 컨테이너를 늘리는 대신 컨테이너 하나가 쓰는 CPU 코어 수가 늘어나며, 값을 올리기 전에 아래 커넥션 예산 계산식에도 반영해야 한다. |

## 데이터베이스 {#database}

`DATABASE_URL`(위 표)이 표준 설정입니다. 아래 합성 대안은 GCP Cloud Run 모듈이 Secret Manager에서 `DB_PASSWORD`를 마운트할 때 DSN을 Terraform state에 굽지 않도록 제공됩니다. **`DATABASE_URL`** 또는 **네 개의 `DB_*` 키 중 하나만** 설정하고, 둘 다 설정하지 마세요. compose 파일은 `DATABASE_URL`과 `DATABASE_URL_APP`만 전달하므로, compose 배포에서는 `DB_*` 키를 설정해도 효과가 없습니다.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `DATABASE_URL` | — | `config.py`, `docker-compose.yml` | 위 참고. |
| `DB_USER` | — | `config.py` | 합성 DSN: 사용자명. 결과 DSN에서 URL 인코딩됨. |
| `DB_PASSWORD` | — | `config.py` | 합성 DSN: 비밀번호. URL 인코딩으로 `@`, `:`, `/`, `#`, `%`가 파싱을 통과합니다. |
| `DB_HOST` | — | `config.py` | 합성 DSN: 호스트. Cloud SQL Auth Proxy 유닉스 소켓 경로(`/cloudsql/...`)도 가능. |
| `DB_PORT` | `5432` | `config.py` | 합성 DSN: 포트. |
| `DB_NAME` | — | `config.py` | 합성 DSN: 데이터베이스명. |
| `POSTGRES_USER` | `trustedoss` | `docker-compose.yml` | postgres 컨테이너 init이 사용. `DATABASE_URL`과 일치해야 함. |
| `POSTGRES_PASSWORD` | — | `docker-compose.yml` | 마법사가 생성. |
| `POSTGRES_DB` | `trustedoss` | `docker-compose.yml` | 데이터베이스명. |
| `DATABASE_URL_OWNER` | 미설정 시 `DATABASE_URL`로 폴백 | `config.py` | L1 역할 분리: DDL 권한을 가진 슈퍼유저 DSN. `alembic upgrade head`와 시작 시 역할 점검에만 쓰임. |
| `DATABASE_URL_APP` | 미설정 시 `DATABASE_URL`로 폴백 | `config.py` | L1 역할 분리: 백엔드와 Celery 워커가 평상시 연결에 쓰는 DML 전용 런타임 DSN. |
| `POSTGRES_APP_PASSWORD` | — | `docker-compose.yml` | 설정하면 Compose가 첫 부팅 시 `trustedoss_app` 역할을 만들 때 쓰는 비밀번호. 위 두 DSN을 선언하는 것만으로는 부족하고, Compose에서 L1을 실제로 돌리려면 이 값도 필요. |
| `REQUIRE_DB_ROLE_SEPARATION` | `false` | `core/db_role.py` | `true`면 연결된 역할에 여전히 DDL 권한이 있을 때 경고 대신 시작을 거부. L1 역할 분리 전체 설정은 [하드닝](../admin-guide/hardening.md) 참고. |

`DB_*` 네 키 중 하나라도 설정되면 **모두** 설정해야 합니다 (그렇지 않으면 합성 분기에서 부팅 시 raise). 포털은 async SQLAlchemy + `asyncpg`를 사용합니다. 커넥션 풀 크기(`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_SYNC_POOL_SIZE`, `DB_SYNC_MAX_OVERFLOW`)는 `.env.example`의 "Postgres connection budget" 절에 정리되어 있습니다. FastAPI 풀 값에 uvicorn 워커 수와 백엔드 레플리카 수를 곱하고 Celery 워커·beat 풀을 더한 값이 Postgres `max_connections` 이내여야 하며, 배포 형태가 이 예산을 넘으면 백엔드가 부팅 시 경고를 남깁니다.

## Redis & Celery

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `REDIS_URL` | `redis://redis:6379/0` | `config.py` | 브로커 + 결과 백엔드. |
| `CELERY_CONCURRENCY` | `2` | `docker-compose.yml` | worker 프로세스 수. 슬롯당 피크 시 ~2 GB RAM 필요. |

## 인증 {#authentication}

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `SECRET_KEY` | — | `config.py` | [필수 키](#required-keys) 참고. HS256 서명. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30` | `config.py` | JWT access token 수명. |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | `config.py` | Refresh token 수명. 회전 + 재사용 탐지 활성화. |
| `REGISTRATION_RATE_LIMIT` | `5/minute` | `config.py` | bcrypt 비밀번호 해시를 수행하는 `POST /auth/register`의 IP별 slowapi 한도. |
| `REFRESH_TOKEN_RETENTION_GRACE_DAYS` | `1` | `tasks/auth_token_retention.py` | refresh token 행이 자신의 `expires_at`을 지난 뒤 며칠까지 남아 있다가 매일 도는 정리 작업에서 삭제되는지. 회전·로그아웃·재사용 탐지로 폐기된 행도 `expires_at` 값 자체는 바뀌지 않으므로, `REFRESH_TOKEN_EXPIRE_DAYS` 한 주기 안에 같은 조건으로 함께 삭제됩니다. 폐기 시각을 따로 추적하는 경로는 두지 않았습니다. |
| `PASSWORD_RESET_TOKEN_RETENTION_GRACE_DAYS` | `1` | `tasks/auth_token_retention.py` | 비밀번호 재설정 토큰 행이 자신의 `expires_at`을 지난 뒤 며칠까지 남아 있다가 삭제되는지. 위 refresh token 항목과 같은 방식입니다. |

## 취약점 데이터 {#vulnerability-data}

포털은 SBOM을 로컬 **Trivy DB**(NVD + OSV + GHSA + EPSS + KEV 통합 번들)에 대조합니다. 라이프사이클은 [취약점 데이터 (Trivy DB)](../admin-guide/vulnerability-data.md) 참조.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `TRIVY_DB_REPOSITORY` | `ghcr.io/aquasecurity/trivy-db` | `config.py` | Trivy DB를 받아오는 OCI 저장소. air-gapped 사내 미러로 오버라이드 — [Air-gapped 운영](../admin-guide/vulnerability-data.md#air-gapped) 참조. |
| `TRIVY_DB_REFRESH_HOURS` | `168` (주간) | `config.py` | `trivy_db_refresh` 태스크의 Celery Beat 주기. 낮추면 신선도↑, 높이면 egress↓. |
| `TRIVY_CACHE_DIR` | `/var/lib/trivy` | `integrations/trivy.py` | DB가 풀리는 디렉터리. 공유 `trivy-cache` 볼륨이 뒷받침 — 워커(rw)와 backend(ro)가 함께 마운트해 관리자 health/disk 패널이 DB 상태를 읽을 수 있다. |
| `TRIVY_TIMEOUT_SECONDS` | `300` | `config.py` | `trivy sbom` 스캔별 타임아웃. 매우 큰 모노레포는 `600`~`900`으로 상향. |

### KEV 카탈로그 {#kev-catalog}

포털은 Trivy DB 번들과 별개로 [CISA KEV(Known Exploited Vulnerabilities, 알려진 악용 취약점) 카탈로그](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)를 하루 한 번 취약점 카탈로그에 동기화합니다(Celery beat 태스크 `trustedoss.kev_catalog_refresh`, 약 1,600건, 등재 해제 포함). KEV 등재 결과는 배지와 대응 기한을 표시하고 기본 **우선순위** 정렬을 구동합니다 — [취약점 — KEV](../user-guide/vulnerabilities.md#kev) 참고.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `KEV_FEED_URL` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | `config.py` | 일일 refresh가 KEV 피드를 내려받는 URL. 사내 미러를 쓰려면 CISA JSON의 미러 주소로 오버라이드하십시오. |
| `KEV_REFRESH_ENABLED` | `true` | `config.py` | 일일 refresh 토글. 피드에 접근할 수 없는 air-gapped 배포는 `false`로 설정하십시오 — refresh를 끄면 KEV 데이터가 로드되지 않으므로 **KEV 배지와 대응 기한이 표시되지 않고**, Priority 정렬은 사실상 심각도 → EPSS로 동작합니다. |
| `KEV_REFRESH_TIMEOUT_SECONDS` | `30` | `config.py` | CISA 피드 다운로드의 아웃바운드 HTTP 타임아웃. |

### 취약점 SLA {#vuln-sla}

심각도별 조치 SLA 기간으로, 결과의 프로젝트 단위 **최초 탐지** 시각(재스캔·재매칭을 거쳐도 승계)부터 계산합니다. 취약점 목록은 이 기간으로 기한과 `overdue` / `imminent` / `ok` 상태를 계산하고, 일일 sweep은 미해결 결과가 기한을 넘기면 인앱 알림을 발행합니다. [취약점 — 조치 SLA와 경과시간 추적](../user-guide/vulnerabilities.md#sla) 참고.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `VULN_SLA_DAYS_CRITICAL` | `7` | `config.py` | Critical 결과의 조치 기간(일). 숫자가 아니거나 0 이하인 값은 시계를 끄는 대신 기본값으로 되돌아갑니다. |
| `VULN_SLA_DAYS_HIGH` | `30` | `config.py` | High 결과의 조치 기간(일). 대체 규칙은 위와 같습니다. |
| `VULN_SLA_DAYS_MEDIUM` | `90` | `config.py` | Medium 결과의 조치 기간(일). 대체 규칙은 위와 같습니다. |
| `VULN_SLA_DAYS_LOW` | `180` | `config.py` | Low 결과의 조치 기간(일). 대체 규칙은 위와 같습니다. `Info` / `Unknown` 심각도에는 기간도 키도 없습니다 — SLA를 부여하지 않습니다. |

:::note 창을 좁히면 조용히 초과가 됩니다
이 값들은 호출 시점에 읽히므로 창을 바꾸려면 설정을 고치고 재시작해야 합니다. 새 창이 기한을 넘긴 것으로 만드는 finding은 전부 과거에 넘긴 것이고, SLA 스윕은 자기 창 안에서 넘은 것만 알리므로 어느 것도 통보되지 않습니다. 아무도 듣지 못하고, 그 변경은 나중에 `?sla=overdue` 목록이 길어진 것으로 드러납니다.

백엔드가 기동할 때마다 `vuln_sla.overdue_at_boot`에 적용 중인 창 값과 심각도별 초과 건수를 함께 남깁니다. 재시작 전후의 두 줄을 비교하면 그 변경이 무엇을 했는지 보입니다. `high`가 30에서 7로, 초과가 40에서 380으로 같은 식입니다. 건수는 규모와 무관하게 정확합니다. 행을 훑는 대신 집계 하나로 세기 때문입니다. 훑는 방식이면 어딘가에서 멈춰야 하고, 그 지점을 넘어선 배포는 변경 전후에 같은 숫자를 보고하게 됩니다.

로그가 전부입니다. 알림은 없으니 사람이 봐야 하고, 이것을 남기는 이유는 몇 달 뒤에 밀린 것이 왜 이렇게 늘었는지 묻는 사람입니다.
:::
| `VULN_SLA_ALERTS_ENABLED` | `true` | `config.py` | 일일 SLA 초과 sweep(Celery beat `trustedoss.vuln_sla_sweep`, 02:45 UTC) 토글. sweep은 외부 송신이 없는 순수 내부 계산이며, 정확히 `false` / `0` / `no` 토큰만 비활성화합니다. |

## 빌드 게이트 {#build--policy-gate}

CI 빌드 게이트는 기본적으로 Critical CVE와 금지 라이선스에서 빌드를 실패시키며, 이 조건들은 env로 구동되지 않습니다. 아래 단일 env 노브는 **선택적** EPSS 차원을 더합니다.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `GATE_MALICIOUS_ENABLED` | `true` | `policy_gate.py` | 빌드 게이트가 알려진 악성 패키지를 차단할지 정합니다. 다른 `GATE_*` 설정과 달리 기본값이 켜짐입니다. 나머지는 이미 있는 신호를 얼마나 엄격히 읽을지 조정하지만 이것은 공격이 그대로 배포될지를 정하기 때문입니다. 심각도와 무관하게 차단합니다. 악성 패키지에는 올라갈 정상 버전이 없습니다. 끄면 `malicious_component_count`가 0이 되는데 이는 확인하지 않았다는 뜻이며 `malicious_gate_enforced`가 그것을 알려 줍니다. `false` / `0` / `no`만 끕니다. |
| `GATE_EPSS_THRESHOLD` | (미설정) | `config.py` | 선택적 EPSS 게이트. `0`~`1` 값. 설정 시 미해결 결과 중 `epss_score >= GATE_EPSS_THRESHOLD`인 것이 있으면 빌드 게이트도 실패하며, 게이트 결과에 `epss_gate_count` + `epss_threshold`가 실립니다. **미설정(기본)이면 EPSS 게이트는 비활성** — 기존 Critical-CVE / 금지-라이선스 조건만 적용됩니다. EPSS 값이 없는 결과는 게이트를 트리거하지 않습니다. EPSS 데이터는 Trivy DB에서 옵니다 — Trivy가 값을 제공하는 CVE만 대상입니다. |

게이트 모델은 [빌드 게이트](./glossary.md#빌드-게이트), CI 워크스루는 [EPSS로 빌드 게이팅](../ci-integration/github-actions.md#epss로-빌드-게이팅-선택) 참고.

## 그룹 {#groups}

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `GROUP_CASCADE_ENABLED` | `true` | `config.py` | 그룹에 부여된 멤버십이나 API 키가 그 그룹의 하위 그룹까지 함께 도달할지 정합니다. 기본값은 켜짐입니다. 관리자가 계층 안으로 실제로 옮겨 넣기 전에는 그룹이 하위 그룹으로 확장되지 않으므로, 아직 그룹을 중첩시키지 않은 배포는 이 값을 켜도 동작이 바뀌지 않습니다. `false`로 설정하면 계층 도입 전의 단일 그룹 범위로 되돌립니다. |
| `GROUP_SEARCH_RATE_LIMIT` | `20/minute` | `config.py` | `GET /v1/groups`의 검색 모드(`?q=`)에 적용되는 slowapi 제한이며, 인증된 사용자별로 키가 매겨집니다. 이 엔드포인트는 프로젝트 생성 화면의 그룹 선택 combobox가 입력할 때마다 호출하는 대상이라, 드릴다운 모드에서 가끔 읽는 것보다 키 입력 빈도에 맞춘 값입니다. |

캐스케이드의 사용자 관점 동작은 [중첩 그룹](../admin-guide/users-and-teams.md)을 참고합니다.

## 스캔 파이프라인 {#scan-pipeline}

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `TRUSTEDOSS_SCAN_BACKEND` | `real` | `config.py` | `real`(서브프로세스 `cdxgen` / scancode / Trivy) 또는 `mock`(픽스쳐 JSON). `mock`은 테스트 하네스의 dev / CI 기본값입니다. 프로덕션은 `real` 유지. |
| `SCAN_ENGINE` | `inprocess` | `config.py` | **코드와 데모의 기본값은 `inprocess`이고 `docker-compose.yml`과 Helm 차트는 `bomlens`로 설정합니다.** 소스 스캔의 SBOM과 취약점 보고서를 만드는 엔진을 고릅니다. `inprocess`는 워커가 직접 빌드 준비, cdxgen, scancode, Trivy를 실행하고, `bomlens`는 워커가 BomLens 이미지의 실행 계획을 Docker API로 실행한 뒤 그 결과를 엔진 계약에 따라 읽습니다. 스캔이 큐에 들어갈 때 읽으며, `bomlens` 소스 스캔은 엔진 워커 전용 큐로 갑니다. `bomlens`에는 스택과 함께 시작되는 `worker-engine`과 Docker API 프록시, `SCAN_WORKSPACE_VOLUME`, `SCAN_TRIVY_CACHE_VOLUME`(`install.sh`와 `upgrade.sh`가 씁니다)이 필요합니다. 그 밖의 값은 `inprocess`로 읽습니다. [동적 스캔 실행기 → 스캔 엔진](../admin-guide/dynamic-scan-executor.md#scan-engine)을 참고하십시오. |
| `SCAN_BOMLENS_IMAGE` | 릴리스에 고정된 이미지 | `config.py` | 실행 계획과 2단계에 쓰는 BomLens 이미지(`repo:tag@sha256:...`)입니다. 비워 두면 이 릴리스가 고정한 이미지를 씁니다. 다이제스트나 태그가 없거나 태그가 `latest`이면 거부합니다. |
| `SCAN_BOMLENS_DEEP_LICENSE_IMAGE` | 릴리스에 고정된 이미지 | `config.py` | scancode를 포함한 BomLens 변형 이미지로, `SCANCODE_ENABLED`가 켜져 있으면 2단계에 씁니다. 형식과 고정 규칙은 `SCAN_BOMLENS_IMAGE`와 같습니다. |
| `SCAN_BOMLENS_NETWORK` | *(비어 있음)* | `config.py` | 패키지 레지스트리에서 의존성을 해석하는 1단계가 연결할 Docker 네트워크입니다. 비어 있으면 1단계를 거부합니다. `host`, `none`, `bridge`, `default`, `trustedoss`, `trustedoss-docker-api`, 이름 대신 쓴 ID, 워커 자신이 연결된 네트워크(이름이나 ID)도 거부하고, 워커가 자기 네트워크를 읽지 못하면 어떤 값이든 거부합니다. `docker-compose.yml`은 `trustedoss-scan-egress`로 설정하며, 이 네트워크는 한 번 만들어 두어야 합니다(관리자 가이드 참고). |
| `DOCKER_HOST` | *(설정 안 함)* | `docker_guard.py` | Docker API 주소입니다. BomLens 엔진 워커에만 설정합니다(`docker-compose.yml`은 `worker-engine`에만 설정). 이 값이 설정되어 있거나(형식 무관), `/var/run/docker.sock` 또는 `/run/docker.sock`에 Docker 소켓이 있거나, `docker-socket-proxy` 이름이 해석되는 워커는 엔진 작업만 실행하고 빌드 준비, cdxgen, govulncheck를 거부합니다. 스캔 대상 저장소의 코드가 이 API로 권한 있는 컨테이너를 만들 수 있기 때문입니다. |
| `SCAN_ENGINE_BACKEND` | `docker` | `config.py` | BomLens 엔진의 컨테이너를 어디서 실행할지 정합니다. `docker`(Docker API, compose 경로) 또는 `kubernetes`(엔진 워커의 네임스페이스에 컨테이너마다 Job 하나, Helm 경로)입니다. 다른 값은 `docker`로 읽습니다. Helm 차트는 엔진 워커에 `kubernetes`를 설정합니다. |
| `SCAN_ENGINE_K8S_NAMESPACE` | *(파드 자신의 것)* | `config.py` | 엔진 Job의 네임스페이스입니다. 비어 있으면 파드 자신의 네임스페이스를 읽습니다. `SCAN_ENGINE_BACKEND=kubernetes`일 때 씁니다. |
| `SCAN_ENGINE_K8S_WORKSPACE_CLAIM` | *(비어 있음)* | `config.py` | 스캔 작업 공간이 있는 PersistentVolumeClaim입니다. 워커가 마운트하고 Job은 하위 경로로 마운트합니다. `kubernetes`일 때 필수이며, 여러 파드가 동시에 마운트할 수 있는 클레임이어야 합니다. |
| `SCAN_ENGINE_K8S_TRIVY_CLAIM` | *(비어 있음)* | `config.py` | 워커의 Trivy 데이터베이스가 있는 PersistentVolumeClaim입니다. 2단계와 이미지 스캔 Job이 읽기 전용으로 마운트합니다. `kubernetes`일 때 필수입니다. |
| `SCAN_ENGINE_K8S_SERVICE_ACCOUNT` | *(네임스페이스 기본값)* | `config.py` | 엔진 Job이 쓰는 ServiceAccount입니다. Job에는 토큰을 주지 않으므로 아무 권한도 필요하지 않습니다. |
| `SCAN_ENGINE_K8S_IMAGE_PULL_SECRETS` | *(비어 있음)* | `config.py` | 엔진 파드가 이미지를 받을 때 쓰는 Secret 이름을 쉼표로 구분해 적습니다. |
| `SCAN_ENGINE_K8S_NODE_SELECTOR` | *(비어 있음)* | `config.py` | 엔진 파드가 놓일 노드가 가져야 하는 `key=value` 쌍을 쉼표로 구분해 적습니다. |
| `SCAN_ENGINE_K8S_PRIORITY_CLASS` | *(비어 있음)* | `config.py` | 엔진 파드의 `priorityClassName`입니다. |
| `SCAN_ENGINE_K8S_FS_GROUP` | *(워커의 그룹)* | `config.py` | 엔진 파드의 `fsGroup`입니다. 워커가 소유한 작업 공간에 엔진 파드가 쓸 수 있게 합니다. |
| `SCAN_ENGINE_K8S_SECRET_NAME` | *(비어 있음)* | `config.py` | 엔진 파드에 줄 자격 증명을 담은 Secret의 이름입니다. 키는 채우는 변수 이름(`HTTPS_PROXY`)을 따릅니다. 로그인 정보가 든 프록시 주소는 이 Secret을 가리키는 참조로만 Job에 전달하며, Secret이 없으면 거부합니다. |
| `BOMLENS_PORTAL_INSTANCE_ID` | `default` | `config.py` | 엔진 컨테이너에 붙는 이 설치본의 이름(`bomlens_portal.instance` 레이블)입니다. 0.27.0 이전 이름은 `TRUSCA_INSTANCE_ID`이며, 이 값이 비어 있으면 옛 이름을 읽고 사용 중단 경고를 기록합니다. 엔진 컨테이너 정리 작업은 자기 값이 붙은 컨테이너만 조회하고 제거하므로, 여러 설치본이 Docker 데몬 하나를 함께 쓰면 설치본마다 다른 값을 지정하십시오. 영문자, 숫자, `.`, `_`, `-`만 쓸 수 있습니다. |
| `CELERY_WORKER_REMOTE_CONTROL` | `true` | `config.py` | Celery 워커가 브로드캐스트 제어 명령(revoke, inspect)에 응답할지 정합니다. `docker-compose.yml`은 Docker API에 접근하는 `worker-engine`에서 `false`로 설정하며, 이 경우 취소된 엔진 스캔은 revoke가 아니라 다음 단계에서 멈춥니다. `false`, `0`, `no`만 꺼짐으로 읽습니다. |
| `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX` | *(비어 있음)* | `config.py` | 1단계 cdxgen 언어 이미지를 받는 위치로, 이미지 이름 앞부분 전체입니다(예: `registry.example/mirror/cdxgen/`, 끝에 `/`가 없으면 붙입니다). 비어 있으면 BomLens 기본값인 `ghcr.io/cdxgen/`을 씁니다. `MODE=PLAN`에 BomLens의 `CDXGEN_IMAGE_PREFIX`로 넘기며, 실행 계획은 공개된 다이제스트를 그대로 쓰므로 미러에는 모든 플랫폼이 같은 다이제스트로 있어야 합니다. 레지스트리 호스트(점이나 포트가 있거나 `localhost`)와 한 단계 이상인 경로가 아닌 값은 컨테이너를 시작하기 전에 스캔을 실패시키며, 오류에는 입력값 대신 규칙만 적습니다. 접두사 아래의 이미지는 모두 허용되므로 cdxgen 이미지만 담은 경로로 지정하십시오(pull-through 캐시라면 `/<proxy-project>/cdxgen/`까지). [오프라인 설치 → 1단계 이미지](../admin-guide/offline-install.md#bomlens-stage1-images)를 참고하십시오. |
| `SCAN_BOMLENS_STAGE1_REPOSITORIES` | *(비어 있음)* | `config.py` | 계획의 1단계 이미지가 시작해야 하는 저장소 접두사 목록(쉼표 구분)입니다. `/`로 끝나지 않는 접두사는 무시합니다. 비어 있으면 `ghcr.io/cdxgen/`을 허용하고, `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX`를 설정했으면 그 접두사만 허용합니다. 이미지 접두사는 목록에 적은 저장소와 함께 항상 허용합니다. |
| `SCAN_BOMLENS_STAGE1_READ_ONLY_ROOT` | `true` | `config.py` | 1단계를 읽기 전용 루트 파일시스템으로 실행합니다. `false`로 바꾸면 빌드 준비가 언어 이미지 안에 설치할 수 있습니다(Python의 `pip install`). 켜 두면 이 설치가 실패해 해당 전이 의존성이 빠집니다. |
| `SCAN_BOMLENS_STAGE1_TIMEOUT_SECONDS` | `1800` | `config.py` | 1단계가 실행될 수 있는 시간(초)입니다. 넘기면 강제 종료하고 소스 트리를 복원하며, 2단계는 매니페스트를 직접 읽는 방식으로 대체합니다. 60..21600 범위로 제한합니다. |
| `SCAN_BOMLENS_STAGE2_TIMEOUT_SECONDS` | `1800` | `config.py` | 2단계가 실행될 수 있는 시간(초)입니다. 2단계가 강제 종료되면 스캔이 실패합니다. 60..21600 범위로 제한합니다. |
| `SCAN_CONTAINER_ENGINE` | `inprocess` | `config.py` | **코드와 데모의 기본값은 `inprocess`이고 `docker-compose.yml`과 Helm 차트는 `bomlens`로 설정합니다.** 컨테이너 이미지 스캔을 실행할 엔진을 `SCAN_ENGINE`과 따로 고릅니다. `inprocess`는 워커가 `trivy image`를 실행하고, `bomlens`는 엔진 워커에서 BomLens 이미지를 `MODE=IMAGE`로 실행해 Docker 소켓 없이 레지스트리에서 이미지를 읽습니다. 스캔이 큐에 들어갈 때 읽습니다. `bomlens`에는 `SCAN_ENGINE=bomlens`와 같은 준비가 필요하고, 레지스트리 인증 정보가 저장된 레지스트리의 이미지는 거부합니다. 그 밖의 값은 `inprocess`로 읽습니다. [동적 스캔 실행기 → 엔진으로 실행하는 컨테이너 이미지 스캔](../admin-guide/dynamic-scan-executor.md#engine-container-scans)을 참고하십시오. |
| `SCAN_BOMLENS_IMAGE_TIMEOUT_SECONDS` | `1800` | `config.py` | BomLens 이미지 스캔 한 번이 실행될 수 있는 시간(초)입니다. 넘기면 중지하고 스캔이 실패합니다. 60..21600 범위로 제한합니다. |
| `SCAN_TRIVY_CACHE_VOLUME` | *(비어 있음)* | `config.py` | 워커의 Trivy 데이터베이스가 있는 명명 볼륨입니다. 네트워크가 없는 2단계에 읽기 전용으로 마운트합니다. `SCAN_DOCKER_VOLUME_STRATEGY=named`에서는 필수입니다(compose: `<project>_trivy-cache`). |
| `SCANCODE_ENABLED` | Docker Compose에서는 `true`, 그 밖에는 꺼짐 | `config.py`, `docker-compose.yml` | 프로젝트 자체 소스 파일의 라이선스를 scancode로 탐지할지 정합니다. `docker-compose.yml`은 `.env`에 값이 없으면 `true`를 전달합니다. compose 없이 실행하면 코드 기본값은 꺼짐이고 Helm 차트도 이 키를 설정하지 않으므로, Helm 설치에서 켜려면 `env.extraEnv`에 넣어야 합니다. 취약점 매칭에는 쓰이지 않으므로, 탐지된 자체 소스 라이선스를 쓰지 않는다면 꺼 두세요. `true` / `1` / `yes`일 때만 켜집니다. |
| `SCANCODE_TIMEOUT_SECONDS` | `600` | `config.py` | scancode first-party 라이선스 단계의 hard wall-clock 한도. 타임아웃 시 declared 라이선스만으로 스캔을 계속합니다(best-effort). |
| `SCANCODE_MAX_FILES` | `20000` | `config.py` | 적격 first-party 파일(제외 필터 적용 후) 상한. 초과 시 scancode를 건너뛰고 declared 라이선스만 유지합니다. |
| `SCANCODE_MAX_DETECTIONS` | `5000` | `config.py` | 스캔당 저장되는 detected 라이선스 결과 수 상한. |
| `SCANCODE_MAX_RESULT_BYTES` | `268435456` (256 MB) | `config.py` | 파싱 전 scancode JSON 아티팩트 상한 — 악의적 트리의 OOM 가드. |
| `SCANOSS_ENABLED` | `false` | `config.py` | SCANOSS vendored-OSS 단계 마스터 opt-in. **기본 비활성.** `true`면 소스 트리를 핑거프린트해 그 핑거프린트(소스 자체는 아님)를 `SCANOSS_API_URL`로 보내 복사된 OSS를 식별 — 그 외부 egress에 동의할 때만 켜세요. `false`면 단계 전체 스킵(스캐너·egress 없음). [컴포넌트·라이선스 → Vendored-OSS 식별](../user-guide/components-and-licenses.md#vendored-oss) 참고. |
| `SCANOSS_API_URL` | `https://api.osskb.org` | `config.py` | 핑거프린트를 매칭할 SCANOSS 지식 베이스 엔드포인트(`SCANOSS_ENABLED=true`일 때만 사용). 자체 호스팅 SCANOSS 인스턴스로 향하게 하면 핑거프린트가 사내에 머뭅니다. |
| `SCANOSS_API_KEY` | *(빈 값)* | `config.py` | `SCANOSS_API_URL`용 선택 API 키(유료/자체 호스팅 엔드포인트). 비우면 무료 `api.osskb.org` 등급 사용. |
| `SCANOSS_TIMEOUT_SECONDS` | `300` | `config.py` | SCANOSS 단계의 하드 wall-clock 제한. 타임아웃 시 vendored-OSS 결과 없이 스캔 계속(best-effort). |
| `TRUSTEDOSS_VERSION` | `unknown` | `config.py` | 이 배포가 자기 버전으로 밝히는 값입니다. SLSA 프로버넌스, About 화면, 그리고 BomLens Portal이 만드는 모든 SBOM의 생성 도구 버전에 쓰입니다. 릴리스 이미지는 빌드 시 태그를 주입하며(`ARG TRUSTEDOSS_VERSION`), `docker-compose.yml`은 이 키를 전달하지 않으므로 `.env`에 값을 적어도 효과가 없습니다. 기본값을 그럴듯한 버전 번호로 두지 않은 것은 의도입니다. 자리표시자를 넣으면 세 곳 모두 존재하지 않는 릴리스를 주장하게 되고, 식별자가 없을 때 `unknown`으로 적는 것이 2026 SBOM 최소 요소가 요구하는 방식입니다. |
| `TRUSTEDOSS_COMMIT` | `unknown` | `config.py` | 이 이미지를 빌드한 커밋입니다. `TRUSTEDOSS_VERSION`과 같은 방식으로 빌드 시 주입됩니다. About 화면과 `bomlens_portal_build_info` 지표에 실려, 운영자가 지금 실제로 돌고 있는 빌드가 무엇인지 확인할 수 있게 합니다. |
| `TRUSTEDOSS_BUILT_AT` | `unknown` | `config.py` | UTC 빌드 시각(ISO 8601)입니다. `TRUSTEDOSS_COMMIT`과 같은 방식으로 주입됩니다. `bomlens_portal_build_time_seconds`로도 함께 발행되어, 수집기가 지표 레이블을 파싱하지 않고도 이미지 나이를 계산할 수 있습니다. |
| `SBOM_AUTHOR` | *(미설정)* | `config.py` | SBOM 데이터를 만든 주체입니다. 내보내는 모든 SBOM에 작성자로 기록합니다. 2026 SBOM 최소 요소가 요구하는 항목인데 스캔으로는 알아낼 수 없습니다. 포털을 운영하는 조직이기 때문입니다. 설정하지 않으면 자리표시자를 넣지 않고 필드를 생략합니다. 자리표시자는 항목만 채울 뿐 받는 쪽에 아무것도 알려 주지 않습니다. |
| `SCAN_SCOPE_FILTER_ENABLED` | `true` | `config.py` | 런타임 스코프 필터의 마스터 스위치: 소스 스캔이 저장·서명·Trivy 매칭 전에 배포되지 않는 의존성(Maven `test`/`provided`, npm `devDependencies`)을 SBOM에서 제거합니다. 외부 전송 없는 순수 로컬 변환입니다. 정확히 `false` / `0` / `no` 토큰만 끕니다. [컴포넌트·라이선스 → 런타임 스코프 필터링](../user-guide/components-and-licenses.md#runtime-scope-filtering) 참고. |
| `SCAN_SCOPE_FILTER_MAVEN_ENABLED` | `true` | `config.py` | 스코프 필터의 Maven 부분(cdxgen scope `optional`/`excluded` 노드 제거). 프로젝트가 Maven `<optional>true</optional>` **런타임** 의존성을 쓰면 끄십시오 — cdxgen이 test scope와 똑같이 `optional`로 태깅해 함께 제거됩니다. |
| `SCAN_SCOPE_FILTER_NODE_ENABLED` | `true` | `config.py` | 스코프 필터의 npm 부분(커밋되었거나 prep 단계가 생성한 `package-lock.json`이 `dev`로 분류한 패키지 제거). lockfile에 없는 패키지는 항상 유지합니다. |
| `SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED` | `true` | `config.py` | 스코프 필터의 경로 부분입니다. manifest가 모두 `test`·`tests`·`examples`·`demo`·`benchmark` 계열 디렉터리 아래에 있는 컴포넌트를 제거합니다(전체 목록은 사용자 가이드). 저장소가 이런 디렉터리의 코드를 배포한다면 끄십시오. 스캔 재사용 지문에 포함되므로 값을 바꾸면 이전 스캔을 재사용하지 않습니다. |
| `LICENSE_FETCH_ENABLED` | `true` | `config.py` | cdxgen 이후 라이선스 보강. cdxgen이 SPDX 라이선스를 못 준 컴포넌트(설치된 패키지가 없는 `requirements.txt` / `go.mod`에서 흔함)에 대해, 컴포넌트의 공개 레지스트리(PyPI / Maven Central / crates.io / pkg.go.dev / RubyGems / NuGet)에 purl로 선언 라이선스를 조회하고 캐시합니다 — "unknown" 라이선스 비율을 낮춥니다. 네트워크로 나가는 것은 패키지명+버전뿐(패키지 매니저가 이미 접속하는 레지스트리)이라 SCANOSS 핑거프린트 egress와 달리 기본 **켬** 입니다. **air-gapped** 배포에서는 `false` / `0` / `no`로 꺼서, 미해석 컴포넌트가 컴포넌트마다 네트워크 타임아웃을 치르지 않고 unknown으로 남게 하십시오. SBOM에 라이선스가 하나만 적혔고 그것이 빌드를 막는 경우에도 fetcher가 다시 확인합니다. 패키지 메타데이터에는 수령자가 고를 수 있는 라이선스가 여러 개 적혀 있는 일이 많은데, SBOM이 그중 첫 번째만 담으면 막을 이유가 없는 패키지가 게이트에 걸립니다. |
| `LICENSE_FETCH_SCAN_BUDGET_SECONDS` | `300` | `config.py` | 스캔 하나가 라이선스 보강을 위한 레지스트리 조회에 쓸 수 있는 시간(초)입니다. 캐시에서 답한 조회는 시간에 들어가지 않습니다. 시간을 다 쓰면 남은 컴포넌트는 라이선스 미상으로 두고, 스캔은 그대로 성공하며, 조회하지 않은 건수를 `scan_metadata.license_enrichment`에 기록합니다. 이 컴포넌트는 "없음"으로 캐시하지 않으므로 다음 스캔이 이어서 조회합니다. 검사는 조회와 조회 사이에 하므로 조회 한 건만큼 넘길 수 있습니다. 숫자가 아니거나 0 이하이면 기본값을 씁니다. |
| `LICENSE_FETCH_CONSECUTIVE_FAILURE_LIMIT` | `30` | `config.py` | 레지스트리가 답하지 않은 조회(연결 오류, 시간 초과, 재시도를 모두 거친 429 또는 5xx)가 이 횟수만큼 연달아 나오면 그 스캔은 라이선스 조회를 멈춥니다. 레지스트리가 "없음"(404)이라고 답한 것은 응답이므로 횟수를 0으로 되돌립니다. 건너뛴 조회는 `scan_metadata.license_enrichment`에 기록하고 캐시하지 않습니다. 정수가 아니거나 0 이하이면 기본값을 씁니다. |
| `LICENSE_FETCH_MAVEN_PARENT_MAX_DEPTH` | `3` | `config.py` | Maven 컴포넌트의 POM에 `<licenses>`가 없으면 `<parent>` POM에서, 그 POM에도 없으면 다시 그 상위 POM에서 라이선스를 가져옵니다. 이 값은 한 번의 조회가 따라가는 상위 POM의 최대 단계 수입니다. 이 단계에 닿으면 오류가 아니라 라이선스 미상으로 둡니다. `0`이면 상속을 끄고 컴포넌트 자신의 POM만 읽습니다. 여러 컴포넌트가 공유하는 상위 POM은 한 번만 조회하고 캐시합니다. 상속으로 얻은 라이선스 행에는 출처 POM이 `raw_data.inherited_from`에 기록됩니다. 정수가 아니거나 음수이면 기본값을 씁니다. |
| `EXTERNAL_PACKAGE_LOOKUP_ENABLED` | `true` | `config.py` | deps.dev 패키지·advisory 조회(도입 전 카탈로그 검색) 기능이 외부로 나가는 호출을 만들지 정합니다. `GET /v1/external-packages`와 `GET /v1/external-advisories/{id}` 둘 다 이 값 하나로 게이팅됩니다. `LICENSE_FETCH_ENABLED`와 같은 성격입니다. 네트워크로 나가는 것은 패키지명·생태계 또는 advisory ID뿐이고 고정된 공개 호스트(`api.deps.dev`)로만 나가므로 기본 **켬**입니다. **air-gapped** 배포에서는 `false` / `0` / `no`로 꺼서 조회 진입점을 숨기고, 호출마다 타임아웃을 겪는 대신 404를 받게 하십시오. |
| `MALICIOUS_ENABLED` | `true` | `config.py` | 알려진 악성 패키지 표시. 릴리스에 함께 담긴 OSV `MAL-` 권고 스냅샷과 컴포넌트를 대조해 공유 카탈로그에 `flagged` / `clear`를 기록합니다. 전부 오프라인이라 외부 통신이 없습니다. 취약점 축이 아니므로 findings를 만들지 않고 심각도 합계에도 들어가지 않습니다. 끄면 값이 비는데, 화면은 이를 *안전*이 아니라 *확인하지 않음*으로 표시합니다. `false` / `0` / `no`만 끕니다. [컴포넌트·라이선스 → 알려진 악성 패키지](../user-guide/components-and-licenses.md#known-malicious-packages) 참고. |
| `MALICIOUS_REFRESH_ENABLED` | `false` | `config.py` | 주간 작업이 OSV 아카이브(약 274 MB)에서 악성 패키지 스냅샷을 다시 만들지 정합니다. 새로 생기는 외부 통신은 모두 그렇듯 기본값이 꺼짐입니다. 같은 작업의 재판정 부분은 외부 통신이 없어 항상 돌기 때문에, 이 값을 켜지 않아도 릴리스를 올리면 기존 행에 반영됩니다. 인터넷이 차단된 설치는 켜지 않습니다. |
| `MALICIOUS_WAIVE_MAX_DAYS` | `30` | `license_policy_service.py` | 악성 패키지 면제의 최대 수명입니다. `LICENSE_WAIVE_MAX_DAYS`보다 짧게 잡았습니다. 라이선스 면제는 결론일 수 있지만 악성 면제는 권고에 이의를 제기하는 동안 시간을 버는 장치이기 때문입니다. 값을 낮춰도 이미 작성된 면제가 짧아지지는 않습니다. |
| `MALICIOUS_SNAPSHOT_STALE_DAYS` | `60` | `config.py` | 관리자 화면이 악성 스냅샷을 오래됐다고 표시하는 기준입니다. 권고가 매일 나오므로 지원 종료 화면의 180일보다 짧습니다. |
| `EOL_ENABLED` | `true` | `config.py` | 지원 종료(EOL) 표시: endoflife.date 추적 제품 목록에 맞는 컴포넌트를 공유 카탈로그에 `eol` / `supported` / `unknown`으로 기록합니다. 완전 오프라인 — 판정은 릴리스에 포함된 스냅샷에서 나오며 외부 전송이 없습니다. 정확히 `false` / `0` / `no` 만 끕니다. [컴포넌트·라이선스 → 지원 종료 표시](../user-guide/components-and-licenses.md#end-of-life-flagging) 참고. |
| `EOL_SNAPSHOT_PATH` | *(빈 값 — 벤더 파일)* | `config.py` | endoflife.date 스냅샷 재정의. air-gapped 설치에서는 연결된 호스트에서 더 신선한 스냅샷을 만들어(`python3 scripts/refresh_eol_snapshot.py`) 마운트한 뒤 이 변수로 지정합니다. |
| `EOL_REFRESH_ENABLED` | `false` | `config.py` | 실시간 수집 opt-in: 주간 beat가 `EOL_FEED_URL_TEMPLATE`에서 신선한 라이프사이클 데이터를 내려받습니다. **기본 꺼짐** — 새로운 외부 전송이기 때문입니다. beat의 로컬 재기록 패스는 이 값과 무관하게 실행됩니다. 정확히 `true` / `1` / `yes` 토큰만 켭니다(fail-closed, SCANOSS 방식). |
| `EOL_FEED_URL_TEMPLATE` | `https://endoflife.date/api/{product}.json` | `config.py` | 실시간 수집용 제품별 API 템플릿(`{product}` 치환). 내부 미러를 지정하면 전송이 사내에 머뭅니다. |
| `EOL_REFRESH_TIMEOUT_SECONDS` | `15` | `config.py` | 실시간 수집 시 제품 요청당 HTTP 타임아웃. `[1, 120]` 범위이며, 전체 수집은 별도로 60초 wall-clock으로 제한됩니다. |
| `WORKSPACE_HOST_PATH` | `/tmp/trustedoss` | `config.py`, `docker-compose.yml` | worker에 `/workspace`로 마운트되는 호스트 디렉터리. 레포 클론 + 스캔 아티팩트(cdxgen SBOM, scancode 출력) 보관. compose 스택은 컨테이너 내에서 `/workspace`로 오버라이드합니다. |
| `SECURITY_CHECK_STORAGE_PATH` | `/var/lib/trustedoss/security-checks` | `config.py` | 업로드한 보안 검사(SARIF) 파일의 최상위 디렉터리로, `WORKSPACE_HOST_PATH`와 분리되어 있습니다. Compose와 Helm은 backend와 `worker-security-check`에 마운트한 볼륨 경로로 설정합니다. [보안 검사 결과 업로드](../admin-guide/security-check-uploads.md)를 참고하십시오. |
| `SECURITY_CHECK_UPLOAD_MAX_BYTES` | `10485760` | `config.py` | 업로드 요청 본문의 최대 크기입니다. 1 MiB에서 32 MiB 사이로 제한합니다. |
| `DEVSECOPS_APPLIED_WINDOW_DAYS` | `30` | `config.py` | 보안 점검 실행이 성공한 뒤 프로젝트 요약에서 `covered`(적용)로 보이는 기간(일)입니다. 이 기간이 지나면 `stale`(오래됨)로 보입니다. 1에서 3650 사이로 제한합니다. |
| `DEVSECOPS_MATURITY_MAX_AGE_DAYS` | `365` | `config.py` | 보안 점검의 마지막 성공이 이 기간(일)보다 오래되면 프로젝트의 성숙도 수준에 더 이상 반영하지 않습니다. 1에서 3650 사이로 제한합니다. |
| `SECURITY_CHECK_RUN_RETENTION_DAYS` | `400` | `config.py` | 보안 점검 실행 기록과 결과 행을 보존하는 일수입니다. 30에서 3650까지입니다. 0이나 더 작은 값은 무기한이 아니며 기본값을 사용합니다. |
| `SECURITY_CHECK_RESULT_RETENTION_DAYS` | `90` | `config.py` | 업로드의 결과 행과 정리본을 보존하는 일수입니다(같은 종류의 최신 실행은 제외). 근거 실행에서 보이지 않은 결과의 보존 기간이기도 합니다. 7에서 3650까지이며 더 작은 값이면 기본값을 사용합니다. |
| `SECURITY_CHECK_RESULT_KEEP_RUNS` | `5` | `config.py` | 도구, 검사 대상, ref마다 결과 보존 기간이 지나도 실행 보존 기간까지 결과를 남기는 최신 완료 실행 수입니다. 1에서 1000까지이며 더 작은 값이면 기본값을 사용합니다. |
| `SECURITY_CHECK_TARGET_RETIRE_DAYS` | `90` | `config.py` | 이 기간 동안 근거 실행이 없는 검사 대상은 정리에서 보호하지 않습니다. 7에서 3650까지이며 더 작은 값이면 기본값을 사용합니다. |
| `SECURITY_CHECK_TARGETS_WARN` | `20` | `config.py` | 한 프로젝트와 검사의 활성 검사 대상이 이 수를 넘으면 Group Admin에게 경고합니다. [보존 기간과 경고](../admin-guide/security-check-uploads.md#retention)를 참고하십시오. |
| `SECURITY_CHECK_PROXY_MAX_BODY_BYTES` | `11534336` | `docker-compose.yml` | Traefik에서 업로드 경로에 거는 본문 상한입니다. 위 값보다 크게 두십시오. |
| `WORKER_SECURITY_CHECK_MEMORY_LIMIT` | `3g` | `docker-compose.yml` | `worker-security-check`의 메모리 상한입니다. |
| `ORT_RULES_PATH` | `/opt/trustedoss/ort/rules.kts` | `docker-compose.yml` | worker 내부 레거시 경로로, ORT 단계 제거 후 잔재입니다. 읽는 곳이 없고 가리키는 파일도 이제 없습니다. 라이선스 단계 분류는 `apps/backend/tasks/scan_source.py`의 `_LICENSE_CATEGORY_DEFAULTS`에서 옵니다. |
| `JSONB_ROW_SIZE_LIMIT_BYTES` | `262144` (256 KB) | `config.py` | writer가 truncate + warn하기 전 행당 JSON 바이트 상한. I-1 무한 페이로드 클래스 가드. |

## 스캔 보존(retention) {#scan-retention}

superseded·노후 스캔 스냅샷을 회수하는 자동 보존 sweep을 조정하는 키입니다. sweep은 6시간 주기 Celery beat 태스크로 실행됩니다. 전체 모델은 [스캔 보존](../admin-guide/scan-retention.md)을 참고하십시오.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS` | `7` | `config.py` | superseded 스냅샷이 sweep에 회수되기 전 보존되는 일수입니다. 동일한 `(project, 정규화된 ref)` 타겟에 더 새로운 성공 스캔이 도착하면 기존 스냅샷이 superseded 됩니다. 타겟별 롤백 이력을 더 길게 유지하려면 값을 높이십시오. |
| `SCAN_RETENTION_KEEP_LAST` | `30` | `config.py` | 나이와 무관하게 **프로젝트당** 보존되는 ref-less·실패 스캔의 최소 개수입니다. sweep은 이 하한 아래로 트림하지 않습니다 — ref 타겟이 없는 ad-hoc·진단 스캔을 보호합니다. |
| `SCAN_RETENTION_MAX_AGE_DAYS` | `180` | `config.py` | hard age 상한. release가 아닌 스캔이 이보다 오래되면 해당 타겟의 live 스냅샷이라도 sweep이 회수합니다. `metadata.release` 라벨이 붙은 스캔은 예외이며 영구 보존됩니다. |

## 웹훅 수신

두 수신 엔드포인트는 공개입니다. 서명이 본문을 덮기 때문에 본문을 읽고 저장소를 찾은 뒤에야 자격을 확인할 수 있습니다. 아래 두 키가 인증 전 호출자가 소비할 수 있는 작업량을 제한합니다. [웹훅](../ci-integration/webhooks.md#요청-한도)을 보세요.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `WEBHOOK_MAX_BODY_BYTES` | `2097152`(2 MiB) | `config.py` | 이 크기를 넘는 본문은 버퍼에 담기 전에 `413`으로 거부합니다. `65536`~`26214400` 범위로 조정되며, 상한은 GitHub이 그 위로는 전송하지 않는 크기입니다. |
| `WEBHOOK_RATE_LIMIT` | `120/minute` | `config.py` | slowapi 한도 문자열이며 출발 IP를 기준으로 셉니다(서명 확인 전에 알 수 있는 신원은 IP뿐입니다). `429`는 전송 하나를 잃는 것이고 어느 Git 호스트도 4xx를 스스로 재시도하지 않으므로, 이벤트를 잃기보다 값을 올리세요. |

## WebSocket 게이트웨이

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `WEBSOCKET_MAX_CONNECTIONS_PER_USER` | `8` | `config.py` | 사용자당 동시 커넥션 상한. 모든 백엔드 프로세스가 공유하는 Redis 기반 레지스트리로 적용되므로 워커나 파드 수와 무관하게 정확합니다(스캔 상세 화면 하나가 탭 하나당 소켓 두 개를 쓰므로, 8이면 탭 네 개를 동시에 열어도 문제없습니다). 사용자를 상한 이상으로 밀어 올리는 커넥션은 받아들이고, 그 사용자의 가장 오래된 커넥션을 close code 1001(`reason="newer_connection"`)로 닫습니다. |
| `WEBSOCKET_MAX_CONNECTIONS_GLOBAL` | `500` | `config.py` | 전체 사용자를 합친 동시 커넥션 상한. 위와 같은 Redis 기반 레지스트리를 씁니다. 이 상한을 넘기게 될 커넥션은 다른 사용자의 커넥션을 대신 닫는 것이 아니라 그 자체를 거부합니다(close code 4429, `reason="capacity_at_limit"`). |
| `WEBSOCKET_AUTH_TIMEOUT_SECONDS` | `1.0` | `config.py` | 첫 `{"type":"auth"}` 프레임을 기다리는 시간. 윈도우 내 미수신 시 1008 / `reason="auth_timeout"`으로 닫힘. |

## 알림

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `SMTP_HOST` | (비어있음) | `config.py` | SMTP 서버. 없으면 이메일 알림이 `NotificationDisabled`를 raise하고 채널은 건너뜁니다. |
| `SMTP_PORT` | `587` | `config.py` | SMTP 포트. 587에서 STARTTLS 기대. |
| `SMTP_USER` | (비어있음) | `config.py` | SMTP 사용자명. |
| `SMTP_PASSWORD` | (비어있음) | `config.py` | SMTP 비밀번호. |
| `SMTP_USE_STARTTLS` | `true` | `config.py` | 465에서 implicit TLS를 요구하는 SMTP 서버 또는 25 테스트 시에만 `false`. |
| `SMTP_FROM` | `no-reply@trustedoss.local` | `config.py` | 아웃고잉 알림의 `From:` 헤더. 환경별 오버라이드 권장. |
| `SMTP_TIMEOUT_SECONDS` | `10` | `config.py` | 호출당 SMTP 소켓 타임아웃. |
| `SLACK_WEBHOOK_URL` | (비어있음) | `config.py` | `super_admin` 알림용 조직 단위 Slack Webhook. 팀별 Webhook은 UI에서 구성. |
| `TEAMS_WEBHOOK_URL` | (비어있음) | `config.py` | 조직 단위 MS Teams Webhook. |
| `NOTIFICATION_HTTP_TIMEOUT_SECONDS` | `10` | `config.py` | Slack / Teams Webhook 아웃바운드 HTTP 타임아웃. |

## 비밀번호 재설정 {#password-reset}

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `PASSWORD_RESET_BASE_URL` | `http://localhost:5173` | `config.py` | 재설정 이메일에 임베드되는 프론트엔드 base URL. 링크 템플릿: `{base}/reset-password?token={token}`. |
| `PASSWORD_RESET_RATE_LIMIT` | `5/minute` | `config.py` | `POST /auth/forgot-password`에 대한 IP별 slowapi 한도. |
| `REFRESH_RATE_LIMIT` | `30/minute` | `config.py` | `POST /auth/refresh`의 IP당 slowapi 상한입니다. 열려 있는 탭마다 주기적으로 갱신하므로 로그인 상한보다 높게 두되, 훔친 refresh 쿠키를 반복 호출해 갓 발급된 access 토큰을 계속 손에 쥐고 있을 수는 없을 만큼 낮게 잡았습니다. |
| `LOGIN_THROTTLE_ENABLED` | `true` | `config.py` | 실패한 로그인을 IP뿐 아니라 주소 단위로도 셀지 여부입니다. 끄면 IP 제한만 남는데, 그것은 여러 주소에 흩어진 추측을 보지 못합니다. |
| `LOGIN_THROTTLE_FAILURES` | `10` | `config.py` | 한 주소가 거절되기까지 허용하는 연속 실패 횟수입니다. IP 제한(분당 5회)보다 일부러 높게 둡니다. 5로 두면 한 대에서 로그인하는 사람이 이쪽에 먼저 걸려서, 문서에 적힌 IP 제한의 여섯 번째 429에 도달할 수 없고 비밀번호를 잘못 입력한 사람이 더 가혹한 쪽을 만나게 됩니다. 이 통제는 여러 출처에서 한 주소로 실패가 쌓이는 경우를 위한 것입니다. |
| `LOGIN_THROTTLE_WINDOWS` | `60,300,900,1800` | `config.py` | 거절이 이어질 때 각 구간의 길이입니다(초). 마지막 값이 상한이며 그 뒤로는 되풀이됩니다. 구간은 스스로 만료되고, 다음 구간을 열려면 시도 한 번이 아니라 문턱만큼의 새 실패가 필요합니다. 그래서 남을 막아 두려면 추측을 계속 이어 가야 합니다. 다만 완전히 막을 수는 없습니다. N회 실패로 거절하는 장치는 N회 실패를 공급할 수 있는 사람이 계속 열어 둘 수 있습니다. 공격자가 멈추지 않아도 되는 복귀 경로는 둘입니다. 받은 편지함이 필요한 비밀번호 재설정, 그리고 `POST /v1/admin/users/{id}/unlock-sign-in` 입니다. 1 미만 값은 경고와 함께 거부됩니다. |
| `PASSWORD_RESET_CONFIRM_RATE_LIMIT` | `5/minute` | `config.py` | `POST /auth/reset-password`에 대한 IP별 slowapi 한도. 이 엔드포인트는 토큰 자체가 자격증명이라 로그인과 같은 추측 공격 표면이고, 그래서 기본값도 로그인과 같게 뒀다. |
| `PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS` | `300` | `config.py` | 같은 주소로 두 번째 재설정 이메일 발송까지 최소 초 수. 쿨다운 시 `Retry-After`로 반환. |

## OAuth (데모 SaaS 전용)

데모 SaaS 배포에 적용. 자체 호스팅 설치는 비워 둡니다(이 경우 `/auth/oauth/{provider}/authorize` 엔드포인트가 503과 `oauth_provider_disabled = true`를 반환).

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `GITHUB_CLIENT_ID` | (비어있음) | `config.py` | GitHub OAuth App client ID. |
| `GITHUB_CLIENT_SECRET` | (비어있음) | `config.py` | GitHub OAuth App client secret. |
| `GOOGLE_CLIENT_ID` | (비어있음) | `config.py` | Google OAuth client ID. |
| `GOOGLE_CLIENT_SECRET` | (비어있음) | `config.py` | Google OAuth client secret. |
| `OAUTH_STATE_TTL_SECONDS` | `300` | `config.py` | 서명된 `state` JWT 수명(CSRF 가드). RFC 6749 §10.12. |
| `OAUTH_HTTP_TIMEOUT_SECONDS` | `10` | `config.py` | OAuth 공급자 API로의 아웃바운드 HTTP 타임아웃. |
| `OAUTH_LOGIN_REDIRECT_DEFAULT` | `http://localhost:5173/` | `config.py` | OAuth 콜백 성공 후 SPA가 도착하는 곳. |
| `OAUTH_LOGIN_REDIRECT_FAILURE` | `http://localhost:5173/login` | `config.py` | 콜백 실패 시 SPA가 도착하는 곳. `?error=oauth_failed` 수신. |

## 통합 인증 (일반 OpenID Connect) {#single-sign-on-generic-openid-connect}

배포처 자체의 인증 제공자입니다. 목록이 아니라 하나입니다. 조직에는 인증 제공자가 하나 있고, 모든 엔드포인트를 발급자의 탐색 문서에서 읽으므로 발급자를 적는 것이 설정의 대부분입니다. `OIDC_ISSUER`를 비워 두면 SSO 버튼이 나타나지 않습니다.

| 키 | 기본값 | 읽는 곳 | 설명 |
|---|---|---|---|
| `OIDC_ISSUER` | (비어있음) | `config.py` | 발급자 URL입니다. 예: `https://login.example.com`. 반드시 `https`여야 합니다. 이 요청 하나가 나머지 모든 엔드포인트를 결정하므로 손댈 수 없어야 합니다. 문서가 지정한 엔드포인트가 발급자와 같은 호스트인지도 로그인 시점에 확인합니다. |
| `OIDC_CLIENT_ID` | (비어있음) | `config.py` | 제공자에 등록한 클라이언트 아이디입니다. |
| `OIDC_CLIENT_SECRET` | (비어있음) | `config.py` | 클라이언트 비밀입니다. 교환은 기밀 클라이언트 인가 코드 흐름입니다. |
| `OIDC_SCOPES` | `openid email profile` | `config.py` | 로그인 시 요청할 스코프입니다. `openid`는 빠뜨려도 다시 채웁니다. |
| `OIDC_GROUPS_CLAIM` | `groups` | `config.py` | 그룹 소속을 담은 userinfo 클레임입니다. 주소와 달리 고집할 표준 클레임이 없습니다. 어느 쪽이든 그룹 목록을 보증해 주는 것이 없기 때문입니다. |
| `OIDC_GROUP_ROLE_MAP` | (비어있음) | `config.py` | `그룹:등급` 쌍을 쉼표로 나열합니다. 첫 로그인 때 만들어지는 팀에서 그 사람이 받을 등급을 정합니다. 비워 두면 모두 기존 등급을 그대로 받습니다. 설정하면 어느 그룹에도 걸리지 않은 사람은 가장 낮은 등급을 받습니다. 그룹을 매핑한 배포라면 어디에도 속하지 않는다는 것 자체가 답이기 때문입니다. `super_admin`은 적어도 무시합니다. 인정하면 인증 제공자에서 그룹을 만들 수 있는 사람이 포털 관리자를 만들 수 있게 됩니다. |
| `AUDIT_EXPORT_URL` | (비어있음) | `config.py` | 쌓이는 감사 기록을 넘겨받을 주소입니다. 비워 두면 꺼지고, 켜든 끄든 감사 API는 그대로입니다. 백그라운드 작업이 5분마다 실행되어 밀린 행을 다 보내거나 4분이 지날 때까지 묶음을 보내고, 수집 시스템이 묶음을 받아들인 뒤에만 위치를 옮깁니다. 한 목적지에는 한 번에 하나의 실행만 작업합니다. 새로 지정한 목적지는 설정한 순간이 아니라 기록의 처음부터 받습니다. |
| `AUDIT_EXPORT_TOKEN` | (비어있음) | `config.py` | 묶음마다 함께 보내는 Bearer 토큰입니다. |
| `AUDIT_EXPORT_BATCH_SIZE` | `500` | `config.py` | 한 번에 보내는 행 수로, 1..5000으로 제한합니다. 밀린 배포는 수집 시스템이 거부할 수 있는 요청 하나로 몰아 보내지 않고, 실행마다 여러 번 나눠 보내며 따라잡습니다. |
| `AUDIT_EXPORT_LAG_SECONDS` | `30` | `config.py` | 반출이 현재 시각보다 최소한 얼마나 뒤에서 읽는지를 정하며, 1..3600으로 제한합니다. 속도 제한이 아닙니다. 행의 시각은 트랜잭션이 시작된 시각이므로, 이 값과 상관없이 반출은 데이터베이스에 아직 열려 있는 가장 오래된 트랜잭션보다 뒤를 읽지 않고, 반출의 데이터베이스 역할로 시작 시각을 볼 수 없는 트랜잭션이 열려 있으면 아무것도 읽지 않습니다. 긴 트랜잭션은 반출을 늦출 뿐 행을 빠뜨리지 않습니다. 하한 1초는 트랜잭션이 시작된 뒤 데이터베이스 목록에 나타나기까지의 짧은 틈을 덮습니다. [감사 로그 → 상시 반출](../admin-guide/audit-log.md#continuous-export) 참고. |

주소는 표준 `email` 클레임에서 가져오고 제공자가 검증했다고 표시해야 합니다. 다른 클레임에서 읽는 설정은 두지 않았습니다. `email_verified`는 `email` 클레임만 보증하므로 다른 곳에서 가져온 주소에는 그 표시가 다른 값을 가리키게 되고, 여러 제공자에서 그 클레임은 사용자가 직접 바꿀 수 있습니다. 클레임 매핑은 제공자 쪽에서 하는 것이 제자리입니다.

발급자와 클라이언트 아이디, 비밀이 모두 있어야 하고 발급자가 https여야 구성됨으로 보고합니다. 하나라도 빠진 배포는 눌렀을 때 실패하는 버튼 대신 아무 버튼도 보이지 않습니다.

포털은 ID 토큰 서명을 검증하지 않습니다. 의도한 선택입니다. 인가 코드를 발급자의 토큰 엔드포인트와 TLS로 직접 교환하고 주체를 같은 경로의 userinfo에서 읽는데, 토큰 엔드포인트에서 곧바로 받은 토큰이라면 OpenID Connect Core §3.1.3.7이 이를 허용합니다. 대신 확인하는 것은 탐색 문서가 설정한 발급자의 것인지, 그리고 문서가 지정한 엔드포인트가 발급자 자신의 호스트인지입니다.

## 큐 적체 알림 (S6)

Compose 배포에는 오토스케일러 계층이 없습니다. 이 절의 키들은 그 대신
제품이 주는 것으로, 용량 계산식([Docker Compose — 스캔 용량](../installation/docker-compose.md#scan-capacity-sizing-and-scaling)
참고)과 짝을 이루는 신호입니다. beat 스윕이 5분마다 두 Celery
큐(`trustedoss.scan`, `trustedoss.default` — S3의 큐 분리)의 브로커 대기
길이를 재고, 한쪽이 임계값을 넘은 채 일정 시간 지속되면 Slack/Teams로
알림 하나를 보냅니다(기존 채널을 그대로 씁니다 — 새 알림 채널이
아닙니다).

`QUEUE_BACKLOG_METRICS_ENABLED`(M2)에 강하게 의존합니다: 이 스윕은 그
지표가 읽는 것과 같은 브로커 값을 읽습니다. M2를 끈 채 이 알림만 켜도
오류가 나지는 않습니다 — 매 틱마다 WARNING 로그를 남기고 건너뜁니다.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `QUEUE_BACKLOG_ALERT_ENABLED` | `false` | `config.py` | 이 알림 스윕 자체의 켬/끔. 기본은 꺼짐이고, `QUEUE_BACKLOG_METRICS_ENABLED`가 함께 켜져 있어야 실제로 의미가 있습니다. |
| `QUEUE_BACKLOG_ALERT_SCAN_QUEUE_THRESHOLD` | `10` | `config.py` | `trustedoss.scan`이 적체로 판단되기 전까지 허용하는 대기 메시지 수. 스캔 슬롯 하나가 수십 분씩 자리를 차지하므로(`scan_hard_time_limit_seconds()`), 스캔 몇 건이 밀려 있는 것은 보통 정상입니다. |
| `QUEUE_BACKLOG_ALERT_DEFAULT_QUEUE_THRESHOLD` | `100` | `config.py` | `trustedoss.default`에 대한 같은 값으로, 한 자릿수 더 큽니다. 이 큐는 알림·백업·감사 반출·카탈로그 갱신 베트처럼 짧고 잦은 작업을 나르므로(S3의 큐 분리 참고), 정상 상태라면 몇 초 안에 비웁니다. |
| `QUEUE_BACKLOG_ALERT_SECURITY_CHECK_QUEUE_THRESHOLD` | `50` | `config.py` | `trustedoss.security_check`에 적용하는 같은 기준입니다. 이 큐는 작업자 프로세스 하나가 문서를 한 건씩 처리합니다. |
| `QUEUE_BACKLOG_ALERT_SUSTAIN_SECONDS` | `600` | `config.py` | 큐가 임계값을 넘은 채 몇 초를 버텨야 알림이 나가는지. 순간적인 폭주(같은 베트 틱에 몰린 웹훅 스캔 여러 건)는 장애가 아니고, 넘긴 뒤에도 이만큼 계속 그 상태면 장애입니다. |
| `QUEUE_BACKLOG_ALERT_COOLDOWN_SECONDS` | `3600` | `config.py` | 같은 큐에 대해 두 알림 사이에 두는 최소 간격. 세 시간짜리 장애라면 5분마다가 아니라 이 간격으로 알립니다. 이 간격을 넘겨서도 여전히 적체 상태면 다시 알립니다 — 한 번만 알리고 마는 방식이 아니라 반복 알림입니다. |

## 용량 부족 응답 (S7)

키 세 개입니다. 앞의 두 개는 대화형 요청이 429(`ConcurrentScanLimitExceeded`,
팀 동시 스캔 캡)를 받을 때 본문에 실릴 수 있는 `estimated_wait_seconds`
필드에만 쓰이고, 요청을 거부할지 말지에는 영향을 주지 않습니다. 세 번째는
용량 부족으로 밀려난 웹훅 스캔을 자동으로 재시도할지를 정합니다.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `SCAN_QUEUE_SLOT_COUNT` | `2` | `config.py` | 이 배포의 스캔 큐 Celery 슬롯 수(Compose는 `WORKER_REPLICAS x CELERY_CONCURRENCY`, Helm은 `worker.scan.replicaCount x worker.scan.concurrency`). 팀 동시 스캔 캡에 걸린 429의 `estimated_wait_seconds`를 계산하는 데만 쓰입니다. 백엔드 프로세스는 실제 워커 수를 스스로 알 수 없으므로 배포 형태에 맞게 설정해야 합니다. 값이 틀려도 예상 대기 시간만 부정확해질 뿐 429 판정 자체는 바뀌지 않습니다. |
| `SCAN_AVERAGE_DURATION_SECONDS` | `1200` | `config.py` | 스캔 슬롯 하나의 평균 점유 시간(20분). 설치 가이드의 용량 계산식이 쓰는 `M` 값과 같고, `SCAN_QUEUE_SLOT_COUNT`와 함께 위 예상 대기 시간을 구하는 데 쓰입니다. 최악값인 하드 상한 3900초와는 일부러 다른 값입니다 — 하드 상한은 전형적인 소요 시간이 아니라 상한선입니다. |
| `WEBHOOK_CAPACITY_RETRY_ENABLED` | `true` | `config.py` | 팀 동시 스캔 캡이나 디스크 가드에 걸려 밀려난 웹훅 스캔을 지수 백오프를 두고 자동으로 재시도할지. 운영자가 배달을 다시 보내야만 복구되던 기존 동작 대신입니다. 이 계획에서 기본값이 켬인 유일한 토글입니다 — 끈 상태가 이전 동작을 보존하는 것이 아니라 이 단위가 고치려는 결함 그 자체이기 때문입니다. 꺼도 운영자가 배달을 수동으로 다시 보내는 경로는 그대로 남습니다. |

## 운영 데이터 보존 {#operational-data-retention}

세 테이블은 반출 커서나 사용 여부 같은 외부 신호를 기다리지 않고, 발생
시각만 기준으로 오래된 행을 정리합니다. 매일 도는 beat 하나가 아래 기간을
지난 행을 지웁니다. 전체 모델과 각 테이블의 보존 기간을 이렇게 정한 근거는
[데이터 보존](../admin-guide/data-retention.md) 문서를 봅니다.

`AUDIT_LOG_RETENTION_DAYS`는 다른 세 키와 성격이 다릅니다. `audit_logs`는
데이터베이스 계층에서 append-only로 강제되는 테이블이라(마이그레이션
0012의 트리거), 이 값은 삭제를 직접 실행하지 않습니다. `AUDIT_EXPORT_URL`로
설정한 목적지에 이미 전달된 행 중에서, 이 값보다 오래된 것이 몇 건인지
매일 세어 로그로만 남깁니다. 실제 삭제는 여전히 두 명의 운영자가 함께
진행하는 수동 SQL 세션입니다([감사 로그 — 보존](../admin-guide/audit-log.md#retention)
참고).

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `AUDIT_LOG_RETENTION_DAYS` | `90` | `config.py` | 이미 반출된 감사 로그 행이 삭제 대상으로 잡히기까지의 나이. 위 설명대로 삭제 자체를 실행하지는 않습니다. |
| `NOTIFICATION_RETENTION_DAYS` | `180` | `tasks/operational_retention.py` | 읽음·안 읽음과 무관하게 앱 내 알림 행이 정리되기까지의 나이. |
| `WEBHOOK_DELIVERY_RETENTION_DAYS` | `90` | `tasks/operational_retention.py` | GitHub·GitLab에서 들어온 웹훅 수신 기록이 정리되기까지의 나이. 기본값을 `AUDIT_LOG_RETENTION_DAYS`와 맞췄습니다. |
| `REPORT_DOWNLOAD_RETENTION_DAYS` | `365` | `tasks/operational_retention.py` | SBOM·NOTICE·취약점 보고서를 내려받은 기록이 정리되기까지의 나이. 셋 중 가장 긴 이유는 연간 컴플라이언스 점검에서 가장 먼저 찾을 이력이기 때문입니다. |
| `TASK_RUN_RETENTION_DAYS` | `90` | `services/task_run_recorder.py` | 배경 작업 실행 이력이 정리되기까지의 나이. 실행 한 번에 한 행이 쌓이므로 사용자 활동이 아니라 스케줄러 트래픽에 비례해 늘어납니다. SLA 초과 sweep이 놓친 실행을 얼마나 거슬러 채울 수 있는지도 이 값이 정합니다. sweep은 이 이력에 남은 마지막 성공 실행부터 시작하므로, `7`보다 작은 값은 7일 범위의 채우기를 줄이고, 그 행이 정리되면 다음 실행은 지난 24시간만 다룹니다. |

## 백업

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `BACKUP_RETENTION_DAYS` | `7` | `scripts/backup.sh` | `scripts/backup.sh --no-prune`로 실행별 오버라이드. |
| `BACKUP_DIR` | `<repo>/backups` | `scripts/backup.sh` | 백업 스크립트가 쓰는 위치. |
| `BACKUPS_ROOT` | `backups`(작업 디렉터리 기준 상대 경로, 이미지에서는 `/app`) | `services/backup_service.py` | Celery 백업·복원 태스크와 `/admin/backup` API가 백업을 읽고 쓰는 위치. 백엔드와 기본 큐를 소비하는 모든 워커에서 같은 볼륨을 가리켜야 합니다. `docker-compose.yml`과 Helm 차트는 모두 `/opt/trustedoss/backups`로 설정합니다. [Helm 설치의 백업](../admin-guide/backup-and-restore.md#helm)을 봅니다. |

## 디스크 가드

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `DISK_HARD_LIMIT_PCT` | `95.0` | `apps/backend/core/config.py` | 빨간 게이지 + 새 스캔 차단 + admin 알림. 허용 범위는 `50`~`100`이고, 범위를 벗어난 값은 가까운 경계로 조정하며 숫자가 아닌 값은 `95.0`으로 되돌립니다. 두 경우 모두 WARNING 로그를 남깁니다. |

## Traefik / TLS

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `DOMAIN` | — | `docker-compose.yml` | [필수 키](#required-keys) 참고. |
| `TLS_EMAIL` | — | `docker-compose.yml` | Let's Encrypt HTTP-01 챌린지가 사용하는 이메일. 인증서 발급에 필수. |
| `TRAEFIK_LOG_LEVEL` | `INFO` | `docker-compose.yml` | 라우팅 이슈 추적 시 `DEBUG`가 유용. |

## 선택적 통합

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `TICKET_STATUS_REFRESH_RATE_LIMIT` | `10/minute` | `config.py` | `POST /vulnerability_findings/{id}/ticket-status/refresh`에 대한 slowapi 한도이며, 인증된 사용자별로 셉니다. Jira 자격증명 자체는 환경변수가 아닙니다 - 조직 관리자가 `PUT /v1/admin/organizations/{id}/ticket-credentials`로 Jira Cloud 호스트마다 로그인 정보 하나를 저장합니다(#385). [티켓 상태](../user-guide/vulnerabilities.md#ticket-status) 참고. |
| `CLIENT_ERROR_REPORT_RATE_LIMIT` | `30/minute` | `config.py` | `POST /v1/client-errors`(프런트엔드 `ErrorBoundary`의 크래시 리포트 수신, #423)에 대한 slowapi 한도이며, 이 엔드포인트는 인증이 없어 IP별로 셉니다(렌더링 크래시는 토큰을 붙일 수 있기 전에도 일어날 수 있습니다). 위 인증 엔드포인트들보다 여유 있게 잡았습니다 - 깨진 렌더링 경로는 한 방문자에게 재렌더링마다 정당하게 다시 던져질 수 있고, 호출 하나의 비용은 bcrypt 해시가 아니라 로그 한 줄입니다. |
| `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` | (설정 안 됨) | 서브프로세스 env, 포털 HTTPS | 포털 자신의 호출과 `git clone`, `cdxgen`, scancode, scanoss, Trivy가 쓰는 프록시입니다. 소문자 `http_proxy` / `https_proxy` / `no_proxy`도 필요합니다. `git clone`은 소문자 `http_proxy`만 읽기 때문입니다. Compose에서는 `.env`가 아니라 `~/.docker/config.json`의 `proxies` 항목(Compose가 두 가지 이름을 모두 넣습니다)이나 `docker-compose.override.yml`에 설정합니다. `docker-compose.yml`은 프록시 변수를 `.env`에서 전달하지 않습니다. [사설 인증기관 → 프록시를 거쳐 나가는 경우](../admin-guide/private-ca.md#outbound-proxy)를 참고합니다. |
| `SSL_CERT_FILE` | (설정 안 됨) | 서브프로세스 env, 포털 HTTPS | Trivy와 cosign과 govulncheck, 그리고 포털 자신의 외부 호출이 쓰는 사설 인증기관입니다. 포털 쪽에서는 신뢰 집합을 갈아치우므로 공용 루트 인증서도 같은 파일에 담아야 합니다. Compose에서는 이 변수와 아래 인증서 변수들을 `.env`가 아니라 `docker-compose.override.yml`에 값과 함께 적습니다. docker-compose 1.29.2 바이너리가 자기 환경의 `SSL_CERT_FILE`을 임시 경로로 설정하므로 `docker-compose.yml`은 이 이름들을 그곳에서 읽지 않습니다. [사설 인증기관](../admin-guide/private-ca.md)을 봅니다. |
| `SSL_CERT_DIR` | (설정 안 됨) | 서브프로세스 env, 포털 HTTPS | `SSL_CERT_FILE` 대신 쓸 수 있는, 해시 이름이 붙은 인증서 디렉터리입니다. 같은 도구들이 읽으며, 둘 다 설정하면 `SSL_CERT_FILE`이 우선합니다. 설정 방법도 같아서 `docker-compose.override.yml`에 적습니다. |
| `NODE_EXTRA_CA_CERTS` | (설정 안 됨) | 서브프로세스 env | `cdxgen`이 쓰는 사설 인증기관입니다. 기존 루트에 더해집니다. |
| `REQUESTS_CA_BUNDLE` | (설정 안 됨) | 서브프로세스 env | `scancode`와 `scanoss`가 쓰는 사설 인증기관입니다. 포털 자신의 호출은 이 변수를 보지 않습니다. |
| `GIT_SSL_CAINFO` / `GIT_SSL_CAPATH` | (설정 안 됨) | 서브프로세스 env | `git clone`이 쓰는 사설 인증기관입니다. git은 `SSL_CERT_FILE`도 `CURL_CA_BUNDLE`도 읽지 않으므로, 사내 저장소를 내려받으려면 이 둘 중 하나가 필요합니다. |
| `REGISTRY_CONFIG_HOST_PATH` | `./secrets/registry` | docker-compose 전용 | 스캔 파이프라인 워커의 고정 컨테이너 경로 `/etc/bomlens-portal/registry`에 읽기 전용으로 마운트되는 호스트 디렉터리입니다. 사설 레지스트리에 필요한 `settings.xml`·`.npmrc`·`pip.conf`·`.netrc` 중 필요한 것을 둡니다. [의존성 해석용 사설 레지스트리](../admin-guide/private-registries.md)를 봅니다. |
| `MVN_ARGS` | (비어있음) | cdxgen 자체의 Maven 호출 | cdxgen이 실행하는 모든 `mvn` 명령에 붙이는 추가 인자입니다. 사설 Maven 레지스트리를 쓰려면 `--settings /etc/bomlens-portal/registry/settings.xml`로 설정하세요. `MAVEN_SETTINGS`라는 변수는 없습니다. Maven 자체는 `~/.m2/settings.xml`이나 `-s`/`--settings` 플래그만 읽습니다. |
| `NPM_CONFIG_USERCONFIG` | (비어있음) | 서브프로세스 env | 대체 `.npmrc` 경로를 가리키는 npm 자체의 환경변수입니다. cdxgen 기능이 아닙니다. |
| `PIP_CONFIG_FILE` | (비어있음) | 서브프로세스 env | 대체 `pip.conf` 경로를 가리키는 pip 자체의 환경변수입니다. cdxgen 기능이 아닙니다. |

## 부트스트랩 / 스크립트

다음 키는 부트스트랩과 데모 시드 스크립트만 읽습니다. 동작 중인 백엔드가 소비하지는 않지만 설치·데모 시점에 설정합니다.

| 키 | 기본값 | 읽는 위치 | 설명 |
|---|---|---|---|
| `ADMIN_EMAIL` | — | `apps/backend/scripts/create_super_admin.py` | 스크립트 실행 시 프로비저닝할 첫 super-admin의 이메일. 읽을 때 소문자화·trim. |
| `ADMIN_PASSWORD` | — | `apps/backend/scripts/create_super_admin.py` | 부트스트랩 super-admin의 비밀번호. 12자 이상 필수 — 그렇지 않으면 스크립트가 중단됩니다. |
| `DEMO_SUPER_ADMIN_PASSWORD` | 이 저장소에 공개된 고정값 | `apps/backend/scripts/seed_demo.py` | 시드된 모든 데모 계정에 부여되는 비밀번호입니다. 설정하지 않으면 생성된 값이 아니라 공개된 고정값이 쓰이므로, 남이 접근할 수 있는 인스턴스에서는 직접 값을 정하세요. `APP_ENV`가 `dev`나 `demo`가 아니면 시드 자체가 실행되지 않습니다. 설정할 경우 12자 이상이어야 합니다. |
| `SUBJECT_USER_ID` | - | `apps/backend/scripts/anonymise_user.py` | 익명화 명령이 개인정보를 지울 대상 사용자입니다. UUID 여야 하며 그 밖의 값이면 명령이 중단됩니다. [사용자 익명화](../admin-guide/user-anonymisation.md)를 참고하십시오. |
| `CONFIRM` | - | `apps/backend/scripts/anonymise_user.py` | 익명화를 실행하려면 `yes` 여야 합니다. 최고 관리자 두 명의 승인은 대상자에 대한 결정이고, 이 값은 운영자가 지금 이 배포에서 이 식별자를 대상으로 실행할 뜻이 있음을 확인하는 것입니다. 되돌릴 수 없습니다. |

## 검증 {#validation}

백엔드는 시작 시 설정을 검증합니다(`apps/backend/main.py` lifespan).

- 비-dev `APP_ENV`에서 `SECRET_KEY`가 32자 미만이면 시작 거부.
- `CORS_ALLOWED_ORIGINS`에 `*`가 포함되고 credentials 허용 시 거부.
- `APP_ENV=prod`에서 origin이 평문 `http://`이면 거부.
- `DB_*` 키가 부분 설정이면 거부(합성 DSN 경로는 all-or-nothing).

실패 시 구조화 로그 라인을 emit하고 프로세스가 크래시 — 관대한 fallback은 없습니다.

## 정상 동작 확인

`.env` 편집 후:

```bash
docker-compose -f docker-compose.yml up -d backend worker-scan worker-default beat
docker-compose -f docker-compose.yml logs --tail=50 backend | grep backend_starting
```

시작 로그가 `app_env` 필드를 담은 단일 `backend_starting` 이벤트를 emit해야 합니다. 시크릿은 결코 로그에 남지 않습니다.

## 함께 보기

- [`/.env.example`](https://github.com/bomlens/bomlens-portal/blob/main/.env.example): 표준 레퍼런스, 항상 최신.
- [아키텍처](./architecture.md)
- [Docker Compose 설치](../installation/docker-compose.md)
- [하드닝](../admin-guide/hardening.md) - 위 키 중 보안과 관련된 것만 추려 작업 순서대로 훑는 가이드.
- [Postgres 크기 산정과 커넥션 튜닝](../admin-guide/postgres-tuning.md) - `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` / `DB_SYNC_*` 뒤에 있는 커넥션 예산 공식.
