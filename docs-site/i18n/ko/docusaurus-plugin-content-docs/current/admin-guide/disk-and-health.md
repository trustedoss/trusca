---
id: disk-and-health
title: 디스크 및 시스템 health
description: 시스템 health 대시보드 읽기, 디스크 압박 가드 설정, 스캔이 실패하기 전 조기 경고에 대응합니다.
sidebar_label: 디스크·health
sidebar_position: 3
---

# 디스크 및 시스템 health

포털은 두 운영자 대시보드를 `/admin` 아래 노출합니다.

- **/admin/health** — 모든 컨테이너 서비스와 Trivy DB 신선도 카드의 현재 상태.
- **/admin/disk** — workspace와 데이터베이스 저장소 사용량(설정 가능한 hard limit 포함).

이 둘이 함께 사용자가 알아채기 전에 문제를 잡습니다.

![Admin 시스템 Health — postgres·redis·celery 그리고 vulnerability data 행 개요](/img/screenshots/admin-health-cards.png)

![Admin 디스크 사용량 — workspace·db 카드와 사용률 게이지](/img/screenshots/admin-disk-list.png)

:::note 대상 독자
호스트를 운영하는 `super_admin`. `docker-compose ps`와 기본 셸에 익숙해야 합니다.
:::

## 시스템 health 대시보드 {#health}

<!-- docs-uat: id=health-api kind=api auth=admin url=/v1/admin/health expect=status:200 tier=nightly -->
**/admin/health** 페이지는 포털이 의존하는 모든 컴포넌트를 나열합니다. 각 행:

- **컴포넌트** — `postgres`, `redis`, `celery`, `disk`, `active_scans`, `last_24h_errors` 중 하나. Trivy DB 신선도는 같은 페이지의 별도 패널에 표시됩니다([취약점 데이터](vulnerability-data.md) 참고).
- **상태** — `ok`(녹색), `degraded`(노랑), `down`(빨강). UI 라벨은 로케일에 따라 다르나(EN 로케일은 "OK / Degraded / Down" 표시) API 계약은 위 소문자 enum을 발신합니다.
- **상세** — `ok`가 아닐 때의 오류 메시지 또는 텔레메트리 요약.

모든 프로브는 페이지(또는 API)가 요청하는 시점에 동기로 실행됩니다. 따라서 행마다 "마지막 점검" 시각이 따로 있는 것이 아니라 페이지 헤더에 **마지막 갱신** 타임스탬프 하나가 표시되며, 페이지의 모든 카드는 같은 프로브 실행 결과를 반영합니다.

대시보드는 React Query 폴링으로 자동 갱신됩니다(기본 30초; 사용자는 페이지 헤더에서 폴링을 일시 정지 가능). WebSocket 스트림이 아닙니다 — 벽 디스플레이를 원하는 운영자는 탭을 열어 두면 폴링 갱신에 의존할 수 있습니다.

### Health 프로브

각 행은 `services/admin_health_service.py`의 실제 프로브에 매핑됩니다.

| 컴포넌트 | 프로브 |
|---|---|
| `postgres` | 애플리케이션의 asyncpg 풀로 `SELECT 1`. |
| `redis` | 동기 redis 클라이언트로 보내는 `PING`. |
| `celery` | Celery `control.ping`이 고정된 2초 안에 응답하는지 확인하며, 값은 응답한 워커 수입니다. |
| `disk` | Workspace 볼륨 사용량을 warn / critical 임계와 비교. |
| `active_scans` | 현재 `queued` 또는 `running` 상태인 스캔 수. 정보성이며 큐 길이가 내부 임계를 넘으면 `degraded`로 표시됩니다. |
| `last_24h_errors` | 최근 24시간 안에 종료 시각 기준으로 실패한 스캔 수. 정보성입니다. 이름은 과거 명칭이라 세는 대상과 맞지 않습니다. |

포털은 `backend`, `worker-scan`, `worker-default`, `beat`, `frontend`, `traefik`을 별도 프로브하지 않습니다. 이들의 liveness는 암묵적입니다. 대시보드가 렌더되면 backend 가동 중, `celery` 행이 `ok`이면 worker(와 worker가 의존하는 broker)도 도달 가능.

### endoflife.date 스냅샷 패널 {#eol-panel}

<!-- docs-uat: id=eol-health-api kind=api auth=admin url=/v1/admin/eol/health expect=status:200 tier=nightly -->
Trivy DB·KEV 피드 패널 아래의 **endoflife.date 스냅샷** 패널은 Components 탭
[EOL 배지](../user-guide/components-and-licenses.md#end-of-life-flagging)의
데이터셋 상태를 보여줍니다.

- **스냅샷 날짜** — 유효 데이터셋의 생성일(릴리스에 포함된 스냅샷과,
  `EOL_REFRESH_ENABLED=true` 인 경우 마지막으로 수집한 스냅샷 중 더 최신).
  180일이 지나면 주황색 **오래됨** 배지로 격상됩니다 — 릴리스를
  업그레이드하거나 `python3 scripts/refresh_eol_snapshot.py`로 스냅샷을
  다시 만드십시오.
- **지원 종료 컴포넌트** — 지원 종료를 지난 카탈로그 컴포넌트 버전의 실시간
  개수.
- **최근 기록 / 해제** — 주간 beat의 재기록 패스가 마지막 실행에서 한 일.
  재기록은 실시간 수집이 꺼져 있어도 실행됩니다 — 순수 로컬 패스로, 더 새
  벤더 스냅샷을 기존 행에 반영하고 목록에서 빠진 제품의 기록을 지웁니다.
- **다음 실행** — 라이브 Celery beat 스케줄에서 유도(기본 일요일 02:15 UTC).

푸터에는 데이터셋 출처(저장소 포함/피드 수집)와 실시간 갱신 여부가 표시됩니다.
실시간 갱신은 **기본 꺼짐**입니다 — [환경변수](../reference/env-variables.md)의
`EOL_REFRESH_ENABLED`를 참고하십시오.

## 디스크 대시보드 {#disk}

<!-- docs-uat: id=disk-api kind=api auth=admin url=/v1/admin/disk expect=status:200 tier=nightly -->
**/admin/disk**는 포털이 신경 쓰는 파일시스템마다 카드 하나를 렌더합니다. 현재 릴리스의 실제 카드는 **workspace**, **trivy_db**, **postgres**, **redis** 입니다(API가 `items: AdminDiskItem[]`으로 반환하고 페이지가 항목당 카드 하나를 렌더). 이전 **dt_volume** 카드는 Dependency-Track 폐기와 함께 제거되었습니다.

각 카드는 warn 임계와 critical 임계가 있습니다.

| 임계 | 기본 | 효과 |
|---|---|---|
| **Warn** | 80% | 노란 카드, 대시보드 배너, 다른 부수 효과 없음. |
| **Critical** | 90% | 빨간 카드, 대시보드 배너, admin 알림 발신. |

`.env`에서 변경:

<!-- docs-uat: id=disk-threshold-env kind=shell ctx=host tier=nightly waiver=env-config-snippet-not-a-command -->
```bash
DISK_THRESHOLD_WARNING_PCT=80
DISK_THRESHOLD_CRITICAL_PCT=90
```

별개로 **스캔 disk-guard**는 단일 `DISK_HARD_LIMIT_PCT`(기본 `95`)를 사용해 workspace 볼륨이 그 라인을 넘으면 **신규 스캔을 차단**합니다. 분리는 의도된 설계입니다 — 대시보드는 더 이르게(80% / 90%) 경고하고 스캔 가드는 더 늦게(95%) 동작해 운영자에게 놀람을 주지 않으면서 출혈을 막습니다.

<!-- docs-uat: id=disk-hard-limit-env kind=shell ctx=host tier=nightly waiver=env-config-snippet-not-a-command -->
```bash
DISK_HARD_LIMIT_PCT=95
```

허용 범위는 `50`부터 `100`까지입니다. 50 미만이면 대부분 비어 있는 볼륨에서도 모든 스캔을 거부하게 되어 임계값이라기보다 "아무것도 스캔되지 않는" 상태로 보이고, 100은 가드를 사실상 끄는 값입니다. 범위를 벗어난 값은 가까운 경계로 조정하고, 숫자가 아닌 값은 `95.0`으로 되돌립니다. 두 경우 모두 변수 이름을 담은 WARNING 로그를 남기므로 `docker-compose logs backend | grep DISK_HARD_LIMIT_PCT`로 적어 둔 값이 그대로 적용됐는지 확인할 수 있습니다.

### "스캔 차단"의 의미

`DISK_HARD_LIMIT_PCT`가 트립되면 `POST /v1/projects/{id}/scans`가 다음을 반환합니다.

```json
{
  "type": "about:blank",
  "title": "Workspace Disk Full",
  "status": 503,
  "detail": "Workspace is at 96% (hard limit 95%). Free space and try again.",
  "instance": "/v1/projects/01H…/scans"
}
```

진행 중 스캔은 **종료되지 않습니다**; 새 제출만 거부됩니다. 작업 손실을 피하면서 출혈은 막습니다.

## 디스크가 가득 찼을 때 할 일

### 1. 원인 식별

스캔 workspace는 `WORKSPACE_HOST_PATH`에 있습니다. 프로덕션 compose(`docker-compose.yml`)는 컨테이너 안에서 이 값을 `/workspace`로 설정합니다. `.env`에서 재정의했다면 그 경로로 바꾸십시오. 각 스캔은 `${WORKSPACE_HOST_PATH}/<scan_id>/` 디렉터리를 생성합니다.

<!-- docs-uat: id=disk-identify-offender kind=shell ctx=host tier=nightly waiver=production-compose-diagnostic -->
```bash
docker-compose -f docker-compose.yml exec backend \
  du -sh "${WORKSPACE_HOST_PATH:-/workspace}"/*  | sort -h | tail -20
```

대개 단일 스캔의 소스 클론(`<scan_id>/source/`) + scancode 라이선스 탐지 출력(`<scan_id>/scancode/scancode.json`)이 workspace를 지배합니다. `cdxgen` 캐시(`<scan_id>/cdxgen/`)도 시간이 지나면서 커집니다.

### 2. 공간 확보

<!-- docs-uat: id=disk-free-space kind=shell ctx=host tier=nightly waiver=destructive-prune-on-production-compose -->
```bash
# 30일 이상 지난 scancode 결과 JSON 삭제(안전 — 다음 스캔에서 재생성).
docker-compose -f docker-compose.yml exec backend \
  find "${WORKSPACE_HOST_PATH:-/workspace}" -name "scancode.json" -mtime +30 -delete

# 30일 이상 지난 cdxgen SBOM 캐시 삭제(안전 — 다음 스캔에서 재생성).
docker-compose -f docker-compose.yml exec backend \
  find "${WORKSPACE_HOST_PATH:-/workspace}" -type d -name "cdxgen" -mtime +30 -exec rm -rf {} +

# 완료된 스캔 하나의 workspace 디렉터리 통째 삭제.
docker-compose -f docker-compose.yml exec backend \
  rm -rf "${WORKSPACE_HOST_PATH:-/workspace}/<scan-id>/"
```

### 3. 검증

정리 후 **/admin/disk**가 ~10초 이내에 갱신됩니다. Hard 임계 아래로 내려가면 스캔이 자동으로 다시 수락됩니다 — 서비스 재시작 불필요.

### 4. 장기 대응

- `WORKSPACE_HOST_PATH`를 더 큰 볼륨으로 이동(`.env` 편집 후 `docker-compose -f docker-compose.yml up -d backend worker-scan worker-default`).
- 로컬 백업이 공간을 많이 차지하면 `scripts/backup.sh`가 만드는 백업은 `BACKUP_RETENTION_DAYS`를 줄이고, 더 필요 없는 수동 백업은 **/admin/backup**에서 삭제합니다. 매일 밤 도는 자동 백업은 7일 고정으로 보관하며 `BACKUP_RETENTION_DAYS`를 읽지 않습니다.
- 백업을 호스트 외부(S3, NFS)로 이동하고 로컬 정리 생략.

## 알림 트리거

디스크 압박은 현재 알림을 생성하지 않습니다 — 운영자는 `/admin/disk`를 직접 모니터링해야 합니다. `disk_pressure` 알림 종류는 로드맵 항목입니다.

## /admin/scans — 스캔 큐와 워커 모니터링

`/admin/scans` 페이지(super-admin 전용)는 조직 전체의 실행 중·대기·성공·실패 스캔을 나열합니다. 운영자는 다음을 수행할 수 있습니다.

- 임의 태스크의 전체 progress 페이로드 + 마지막 로그 프레임 검사.
- 멈춘 스캔 강제 취소(`POST /v1/admin/scans/{scan_id}/cancel`).
- 상태·종류·프로젝트 이름으로 필터링. (워커별 필터는 없습니다 — 스캔은 어느 워커가 집어 갔는지 기록하지 않습니다.)

백엔드: `apps/backend/api/v1/admin/scans.py`. UI: `apps/frontend/src/features/admin/scans/AdminScansPage.tsx`.

## 지표 수집 {#metrics}

기본값은 꺼짐입니다. `METRICS_ENABLED=true`로 두면 `/metrics`에서 Prometheus
텍스트 형식을 제공합니다.

꺼짐은 403이 아니라 404입니다. "권한 없음"이라고 답하는 모니터링 엔드포인트는
물어본 사람에게 이 호스트가 무엇이고 누가 운영하는지를 알려 줍니다. 수집
대상을 두지 않기로 한 배포는 그 기능이 없는 배포처럼 보여야 합니다. 토큰이
틀렸을 때도 같은 이유로 404입니다.

<!-- docs-uat: id=metrics-off-by-default kind=api url=/metrics expect=status:404 tier=nightly -->
공개하는 항목은 고정된 집계 목록입니다.

| 계열 | 레이블 | 세는 것 |
|---|---|---|
| `bomlens_portal_projects_total` | | 보관된 것을 포함한 프로젝트 수 |
| `bomlens_portal_scans_total` | `status` | 상태별 스캔 수. 대기·실행 중이 지켜볼 값입니다 |
| `bomlens_portal_vulnerability_findings_open` | `severity` | 열린 발견 수. CVE가 아니라 프로젝트별로 셉니다 |
| `bomlens_portal_component_approvals_pending` | | 처리를 기다리는 승인 수 |
| `bomlens_portal_users_active` | | 로그인할 수 있는 계정 수 |
| `bomlens_portal_service_accounts_active` | | 아직 인증되는 자동화 주체 수 |
| `bomlens_portal_workspace_disk_used_ratio` | | 작업 공간 볼륨 사용률, 0에서 1 |
| `bomlens_portal_task_runs_24h` | `task`, `outcome` | 최근 하루 동안의 배경 작업 실행 수. `outcome=running`은 시작한 뒤 종료를 보고하지 않은 실행입니다 |
| `bomlens_portal_task_run_duration_seconds_p50_24h` | `task` | 최근 하루 동안 끝난 실행의 소요 시간 중앙값 |
| `bomlens_portal_task_run_duration_seconds_p95_24h` | `task` | 같은 값의 95 백분위수 |
| `bomlens_portal_vuln_db_last_update_timestamp_seconds` | | 취약점 데이터베이스가 업스트림에서 마지막으로 갱신된 유닉스 시각. 내려받은 적이 없으면 `0` |
| `bomlens_portal_vuln_db_refresh_interval_hours` | | 설정된 갱신 시도 간격(시간) |
| `bomlens_portal_task_runs_last_recorded_timestamp_seconds` | | 가장 최근 작업 이력 행의 유닉스 시각. 테이블이 비어 있으면 `0` |
| `bomlens_portal_scans_finished_24h` | `status` | 최근 하루 동안 `succeeded`, `failed`, `cancelled`로 끝난 스캔 수. 아래 세 계열의 분모 |
| `bomlens_portal_scan_stages_degraded_24h` | `stage`, `reason` | 최근 하루 동안 끝난 스캔 가운데 선택 단계가 열화된 스캔 수. 프로젝트 개요 탭에 나오는 목록과 같습니다. 단계와 사유 조합은 창 안의 스캔이 기록해야 나타납니다 |
| `bomlens_portal_scan_scancode_skipped_24h` | `reason` | 최근 하루 동안 끝난 스캔 가운데 프로젝트 자체 파일의 라이선스 탐지가 실행되지 않은 스캔 수. 관리자가 일부러 끈 경우는 세지 않습니다 |
| `bomlens_portal_scan_license_lookups_skipped_24h` | `reason` | 최근 하루 동안 끝난 스캔이 하지 못한 라이선스 조회 수의 합. 조회 300건을 건너뛴 스캔 하나는 300으로 셉니다 |

프로젝트·패키지·저장소·사람 이름은 출력 어디에도 나오지 않습니다. 목록은
저장소의 픽스처로 고정돼 있어, 누군가 공개해도 되는지 판단하지 않으면 계열을
추가할 수 없습니다.

작업 이력 계열 넷은 카운터가 아니라 하루 창을 기준으로 한 게이지입니다. 작업 이력은
보존 주기에 따라 정리되므로 누적 카운트로 내면 정리가 돌 때 값이 줄고, 수집기는 줄어드는
카운터를 프로세스 재시작으로 읽습니다. 창 길이를 이름에 넣은 이유는 창이 바뀌면 계열의
뜻이 달라지기 때문입니다.

취약점 데이터베이스 계열 둘은 함께 봐야 합니다. 시각은 데이터가 언제 멈췄는지를, 간격은 그
상태가 얼마나 지속돼도 되는지를 말합니다. 하나만으로는 판단할 수 없습니다. 폐쇄망에서 더 성긴
주기로 미러링하는 배포는 고장이 아니고, 그것과 실제로 멈춘 배포를 가르는 것이 간격이기
때문입니다. 지표에는 신선도 판정을 넣지 않습니다. 관리자 화면이 쓰는 fresh·stale 구분은
사람이 보는 화면을 위한 것이고, 계열에 담으면 그 판단이 수집기 손을 벗어납니다.

이 값에 경보가 필요한 이유는 낡은 데이터베이스가 조용하기 때문입니다. 스캔은 계속 돌고,
데이터베이스가 멈춘 시점에 알던 것을 계속 찾아내고, 성공을 보고합니다. 어느 배포는 46일
뒤처진 채로 모든 스캔이 정상이었고, 그것을 드러낸 것은 다른 일로 디스크를 살펴보던 사람이었습니다.

`bomlens_portal_task_runs_last_recorded_timestamp_seconds`에는 별도 경보를 걸어 둘 만합니다.
이 값은 작업이 아니라 기록 장치를 봅니다. 이력 기록은 작업을 실패시키지 않도록 설계돼
있어서 데이터베이스 권한이 빠지거나 마이그레이션이 돌지 않아도 어디에도 오류가 나지
않고, 다른 모든 것이 정상으로 보이는 채 이 값만 멈춥니다. 기본 임계는 제공하지 않습니다.
이 저장소의 주기 작업은 5분에서 주 단위까지 걸쳐 있고 어느 것을 켜 두는지는 배포마다
다르므로, 각 배포에서 가장 촘촘한 주기와 견주어 정하십시오.

스캔 계열 넷은 프로젝트 하나의 개요 탭으로는 알 수 없는 것, 곧 어떤 단계가 모든
스캔에서 실패하고 있는지를 보여 줍니다. 워커 이미지에서 scancode가 빠지면 프로젝트마다
안내가 따로 뜨지만, 하나의 문제로 보이는 것은 `bomlens_portal_scans_finished_24h` 대비
`bomlens_portal_scan_scancode_skipped_24h`가 오를 때뿐입니다. 작업 이력 계열과 같은 이유로
`completed_at` 기준 하루 창의 게이지입니다. 스캔도 보존 주기에 따라 정리되기 때문입니다.
이 릴리스가 모르는 단계나 사유(다른 버전이 남긴 기록이나 형식이 깨진 기록)는 버리지 않고
`unknown`으로 셉니다. 기본 임계는 제공하지 않습니다. 건너뛴 단계의 비율이 어느 배포에서는
평소 수준이어도 다른 배포에서는 장애일 수 있기 때문입니다.

`METRICS_TOKEN`은 수집기가 제시해야 하는 토큰입니다. `/metrics`가 외부에
노출되지 않고 모니터링 시스템이 내부 망에서 접근하는 일반적인 구성이라면
비워 두십시오. 수집기 설정 파일에 들어가는 공유 비밀은 관리 대상이 하나 더
느는 일입니다. 통제하지 않는 곳에서 접근할 수 있다면 지정하십시오.
`Authorization: Bearer <토큰>`과 토큰만 넣는 형식 둘 다 받습니다. 수집기마다
방식이 다르기 때문입니다.

이 엔드포인트는 포털 세션을 요구하지 않습니다. 세션을 요구하면 모니터링
시스템이 계정을 하나 갖게 되고, 그것은 설정 파일에 남기기에 토큰보다 나쁜
자격 증명입니다.

## 정상 동작 확인

변경 후:

<!-- docs-uat: id=disk-verify-health-green kind=manual tier=manual -->
1. **/admin/health**가 모두 녹색.
<!-- docs-uat: id=disk-verify-disk-warn kind=manual tier=manual -->
2. **/admin/disk**가 warn 라인 아래.
<!-- docs-uat: id=disk-verify-test-scan kind=manual tier=manual -->
3. 임의 프로젝트 대상 테스트 스캔이 end-to-end 성공.

## 트러블슈팅

:::info 먼저 확인할 로그
- `docker-compose logs --tail=200 backend | grep disk_threshold` — 임계 검사 태스크의 직전 판정.
- `/admin/disk` API — 카드별 분해 JSON(workspace, trivy_db, postgres, redis).
- 호스트: `df -h /opt/trustedoss && docker system df`.
:::

### Health 페이지는 모두 `healthy`인데 사용자가 불만

대시보드는 liveness 스냅샷이지 전체 기능 보장이 아닙니다. Liveness가 통과하더라도 다음이 가능:

- 워커가 작업을 받았으나 하위 프로세스에서 멈춤(매우 드뭄). 워커 재시작.
- Trivy DB가 디스크에 있지만 오래 갱신되지 않음 — 주간 refresh 확인은 [취약점 데이터 — 트러블슈팅](./vulnerability-data.md#트러블슈팅) 참조.

### 디스크 게이지가 잘못됨

게이지는 backend 컨테이너 내부에서 호스트 마운트 볼륨을 읽습니다. 최근에 `WORKSPACE_HOST_PATH`를 변경하고 컨테이너를 다시 만들지 않았으면 게이지가 이전 볼륨을 가리킵니다. `docker-compose -f docker-compose.yml up -d backend worker-scan worker-default`를 실행합니다.

### Hard limit가 너무 공격적

높이세요. 95%는 호스트 디스크가 바닥나기 전에 운영자가 대응할 여유를 주는 `DISK_HARD_LIMIT_PCT`의 보수적 기본값입니다. 모니터링이 더 이르게 잡으면 낮출 수 있습니다. Warn 임계(80%) 이상에서 일상 운영하는 것은 디스크 추가 신호입니다.

## 로드맵

다음 기능들은 초기 문서에 언급되었으나 v0.10.0 에는 **반영되지 않았습니다**.

- Health 대시보드의 `backend`, `worker-scan`, `worker-default`, `beat`, `frontend`, `traefik` 컴포넌트별 liveness 프로브(현재는 대시보드 렌더링과 `celery` 행에서 추론).
- WebSocket 스트리밍 health 갱신(현재는 React Query 폴링 사용).
- 계획된 `vulnerability_data` 행 이외 컴포넌트의 다중 샷 연속-미스 상태 머신.

## 함께 보기

- [취약점 데이터 (Trivy DB)](./vulnerability-data.md)
- [백업·복원](./backup-and-restore.md)
- [환경변수](../reference/env-variables.md)
