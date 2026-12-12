---
id: security-check-uploads
title: 보안 검사 결과 업로드
description: SARIF 업로드를 처리하는 작업자, 저장소, 상한, 백업 동작을 설명합니다.
sidebar_label: 보안 검사 결과 업로드
---

# 보안 검사 결과 업로드

CI 작업은 SARIF 2.1.0 결과를
`POST /v1/projects/{project_id}/security-checks/sarif`로 보내고,
`GET /v1/security-check-runs/{run_id}`에서 처리 상태를 조회할 수 있습니다. 이
문서는 운영자가 알아야 할 구성을 설명합니다.

요청 필드, 상한, 오류 유형은 [SARIF 업로드 API](../reference/sarif-upload-api.md)
레퍼런스에 있습니다.

## 작업자

`worker-security-check`(Compose 서비스이자 Helm Deployment)만
`trustedoss.security_check` 큐를 소비합니다. 큰 문서 하나가 메모리 대부분을
쓰기 때문에 한 번에 작업 하나만 실행하며 메모리 상한은 3 GiB입니다. 백업,
복원, 10분마다 도는 업로드 파일 정리도 이 작업자가 실행합니다. 그래서 백업이나
복원이 오래 걸리면 업로드 처리가 늦어지고, 큰 업로드가 이어지면 백업과 복원이
늦어집니다.

상한은 `WORKER_SECURITY_CHECK_MEMORY_LIMIT`(Compose) 또는
`worker.securityCheck.resources`(Helm)로 바꿉니다.

## 저장소

업로드 파일은 `security-checks-data` 볼륨(Compose) 또는
`<release>-security-checks` 클레임(Helm)에 저장하며, backend와
`worker-security-check`가 마운트합니다.

| 볼륨 안의 경로 | 내용 | 백업 포함 |
|---|---|---|
| `incoming/` | 처리를 기다리는 업로드 원본입니다. 비밀 값이 들어 있을 수 있으며, 처리한 뒤 삭제합니다. | 제외 |
| `<프로젝트 id>/` | 증적으로 보관하는 정리본입니다. | 포함 |

정리본은 실행 기록이 보존 기간을 지나면 정리 작업이 삭제합니다([보존
기간](#retention) 참고). 다만 프로젝트, 도구, 스캔 대상, ref 수가 늘면 볼륨과 백업도
커지므로 여유 공간을 확인하십시오.

볼륨 전체를 스냅샷으로 뜨면 `incoming/`도 담깁니다. 이런 스냅샷은 비밀 값이
들어 있을 수 있는 자료로 다루십시오.

## 상한

| 상한 | 기본값 |
|---|---|
| 요청 본문 | 10 MiB(`SECURITY_CHECK_UPLOAD_MAX_BYTES`) |
| 역방향 프록시의 본문 상한 | 11 MiB(Compose는 `SECURITY_CHECK_PROXY_MAX_BODY_BYTES`, Helm은 `ingress.uploads.securityCheck.bodySize`) |
| 진행 중인 업로드 | API 키나 사용자당 6건, API 프로세스당 24건 |
| 프로젝트 하나에서 처리를 기다리는 실행 | 200건 |

프로세스의 업로드 자리와 대기 실행의 4분의 1은 해당 프로젝트의 기준 업로드
키만 쓸 수 있습니다. 그 밖의 업로드는 18건, 150건에서 503을 받습니다.

Helm의 ingress-nginx에서는 업로드 경로에 별도 Ingress가 있습니다. [업로드 크기
상한](../installation/helm.md#upload-limits)을 참고하십시오.

요청 상한을 올리면 프록시 상한도 함께 올리십시오. 프록시 상한을 넘는 요청은
API에 닿기 전에 프록시가 거절합니다.

## 응답 순서 {#response-order}

API는 다음 순서에서 처음 해당하는 응답을 돌려줍니다. 인증(401), 읽기 전용
키(403), 프로젝트 열람 권한(404), 역할(403), 호출 빈도(429)를 먼저 확인합니다.
그다음 본문의 크기(413), 형식(415), 내용(422)을 보고, 마지막으로 프로젝트나
실행의 상태(409)를 확인합니다. 서버 용량에 따른 응답(429, 503)은 본문을 읽기
전에 나가며, 본문이 너무 느리게 도착하면 408을 받습니다. 408, 429, 503은 다시
시도하십시오.

<!-- docs-uat: id=security-check-upload-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sarif expect=status:401 tier=nightly -->
- 토큰이 없으면 프로젝트와 본문에 관계없이 401입니다.

<!-- docs-uat: id=security-check-upload-404 kind=api method=POST auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sarif expect=status:404 tier=nightly -->
- 볼 수 없는 프로젝트는 본문이 잘못됐더라도 404입니다.

<!-- docs-uat: id=security-check-upload-415 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sarif expect=status:415 tier=nightly -->
- 업로드할 수 있는 프로젝트에 `multipart/form-data`가 아닌 본문을 보내면 415입니다.

<!-- docs-uat: id=security-check-run-404 kind=api auth=admin url=/v1/security-check-runs/00000000-0000-0000-0000-000000000000 expect=status:404 tier=nightly -->
- 볼 수 없는 실행 id는 404입니다.

## 결과 조회 {#reading-results}

아래 엔드포인트는 로그인한 사용자의 액세스 토큰만 받습니다. API 키로 호출하면
401입니다. CI 작업이 가진 키로는 프로젝트 결과를 읽거나 그 키를 근거 키로
지정할 수 없습니다.

| `/v1/projects/{project_id}/security-checks` 아래 경로 | 역할 | 내용 |
|---|---|---|
| (이 경로 자체) | Viewer | 여섯 점검의 상태와 성숙도 단계 |
| `/runs` | Viewer | 최신순 실행 이력(`check_type`, `ref`, `trigger`, `baseline_eligible`, 최대 100인 `limit`, `cursor`) |
| `/runs/{run_id}/rules` | Viewer | 규칙별 결과 건수 |
| `/runs/{run_id}/document` | Developer | gzip으로 압축한 정제 SARIF 사본 |
| `/upload-keys` | Developer | 업로드에 쓸 수 있는 API 키, 지금 업로드할 수 있는지, 거절 내역 |
| `/{check_type}/baseline-keys` | 조회는 Developer, 변경은 Group Admin | 근거 업로드 키 |

`GET /v1/api-keys/{key_id}/upload-rejections`는 최근 24시간 동안 키 하나에서
거절된 업로드를 모두 보여 줍니다. 그 키를 볼 수 있는 사용자가 호출합니다.

내려받기 전에 저장된 SHA-256과 대조합니다. 일치하지 않는 사본은 보내지 않고
500으로 응답합니다.

<!-- docs-uat: id=security-check-summary-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks expect=status:401 tier=nightly -->
- 토큰이 없으면 요약 조회는 401입니다.

<!-- docs-uat: id=security-check-summary-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/security-checks expect=status:200 tier=nightly -->
- 볼 수 있는 프로젝트는 업로드가 없어도 요약 조회가 200입니다.

<!-- docs-uat: id=security-check-document-404 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/runs/00000000-0000-0000-0000-000000000000/document expect=status:404 tier=nightly -->
- 그 프로젝트의 실행이 아니면 404입니다.

## 점검 상태와 성숙도 {#check-states}

| 상태 | 뜻 |
|---|---|
| `covered` | 가장 최근 성공이 기간 안에 있음 |
| `stale` | 가장 최근 성공이 기간보다 오래됨 |
| `failed` | 가장 최근 시도가 실패했고 그 뒤 성공이 없음 |
| `never` | 성공 기록이 없음 |
| `not_applicable` | 사유와 함께 프로젝트에 해당 없음으로 선언함 |

기간은 `DEVSECOPS_APPLIED_WINDOW_DAYS`(30일)입니다. 스캔 예약이 있는 프로젝트의
포털 자체 스캔은 예약 주기의 두 배에 15분을 더한 값입니다. 작업이 취약점을
발견했다고 보고한 것은 실패가 아닙니다.

2단계는 `secret_detection`과 `sca`를 요구합니다. 3단계는 여기에 `sast`,
`container`, `iac`를 더합니다. `covered`와 `stale`은 적용한 것으로 셉니다. 다만
가장 최근 성공이 `DEVSECOPS_MATURITY_MAX_AGE_DAYS`(365일)보다 오래되면 세지
않습니다. 해당 없음인 점검은 요구하지 않습니다. `dast`는 표시만 하고 요구하지
않으며, 4단계는 아직 기준이 없습니다.

실행 기록은 두 설정 중 긴 쪽의 기간까지 읽습니다. 그 기간에 기록이 없는 점검은
더 오래된 기록을 읽으므로, 오래전에 성공한 점검은 여전히 `stale`이고 실행
기록이 전혀 없는 점검만 `never`입니다. 그 기간에 기록이 있으면 더 오래된 실패는
상태를 바꾸지 못하므로 읽지 않습니다. 이때 `last_failure_at`에는 그 기간 안의
실패만 나타납니다.

## 전사 현황과 ISO/IEC 18974 증적 {#company-wide}

아래 엔드포인트도 로그인한 사용자의 액세스 토큰만 받습니다. `/v1/dashboard`
아래 두 엔드포인트는 호출한 사용자가 볼 수 있고 보관되지 않은 프로젝트를 모두
셉니다. 다른 대시보드 엔드포인트와 같은 범위입니다.

| 엔드포인트 | 역할 | 내용 |
|---|---|---|
| `GET /v1/dashboard/devsecops` | Viewer | 팀별로 묶은 프로젝트마다 여섯 점검의 상태, 성숙도 분포, 최근 실패, ISO/IEC 18974 요약 |
| `GET /v1/dashboard/evidence/iso-18974` | Viewer | 항목마다 기록이 있는 프로젝트 수와 대상 프로젝트 수 |
| `GET /v1/projects/{project_id}/evidence/iso-18974` | Viewer | 프로젝트 하나의 항목별 상태와 기록으로 가는 링크 |

성숙도 분포는 3단계를 두 가지로 나눕니다. 요구하는 점검을 모두 실행하는
프로젝트와 해당 없음으로 선언한 점검이 있는 채로 3단계가 된 프로젝트입니다.
최근 실패는 최근 `days`일(1~30, 기본 7) 동안의 실행 가운데 처리에 실패했거나,
도구가 끝까지 실행되지 않았다고 보고했거나, CI가 실패로 보고한 실행입니다. 목록에는
최신 20건을 담고 `recent_failure_count`는 전체 건수를 셉니다.

행렬은 팀 50개, 프로젝트 500개까지 보여 주며 성숙도가 낮은 프로젝트가 먼저
옵니다. 빠진 부분은 `truncated`, `team_count`, `shown_team_count`,
`project_count`, `shown_project_count`로 알려 줍니다. 합계, 분포, 실패 건수,
증적 요약은 항상 모든 프로젝트를 기준으로 합니다.

증적 항목의 상태는 `recorded`, `partial`, `none`, `out_of_scope` 넷 중 하나입니다.
포털은 자기가 가진 기록만 가리킬 수 있으며, 각 프로젝트의 현재 스캔(성공했고
대체되지 않은 스캔)에서 읽습니다.

| 항목 | 기록 |
|---|---|
| 4.1.5.1 | SCA나 컨테이너 점검이 `covered`. 절차 자체는 문서이므로 `partial`까지만 됨 |
| 4.3.1.1 | 스캔 예약이 동작하고, 성공한 스캔에 릴리스 라벨이 두 개 이상 있음 |
| 4.3.1.2 | 릴리스 라벨이 있는 성공한 스캔(`partial`: 라벨 없는 현재 성공 스캔) |
| 4.3.2.1 | SCA나 컨테이너 점검이 성공했고, 새 취약점 데이터로 다시 매칭한 스캔이 있음 |
| 4.3.2.2 | 상태를 지정한 취약점 결과(`partial`: VEX로 내보낼 현재 성공 스캔) |
| 4.1.4.2 | 프로그램 지표가 생기기 전까지 `none` |
| 4.1.1, 4.1.2, 4.1.3, 4.2.1, 4.2.2 | `out_of_scope`: 조직 문서로 준비하며 `organization_documents`에 적혀 있음 |

여러 프로젝트를 합칠 때는 모든 프로젝트에 기록이 있으면 `recorded`, 어느
프로젝트에도 기록이 전혀 없으면 `none`, 그 밖에는 `partial`입니다. SAST, IaC,
DAST 실행은 어느 항목에도 세지 않고, 시크릿 탐지는 Trusted OSS 대응표에 연결된
항목이 없습니다. 이 점검들은 `other_checks`에 따로 나옵니다. 모든 응답에는 인증
판정이 아니라는 고지가 영어와 한국어로 붙습니다.

<!-- docs-uat: id=devsecops-dashboard-401 kind=api url=/v1/dashboard/devsecops expect=status:401 tier=nightly -->
- 토큰이 없으면 대시보드는 401입니다.

<!-- docs-uat: id=devsecops-dashboard-200 kind=api auth=admin url=/v1/dashboard/devsecops expect=status:200 tier=nightly -->
- 토큰이 있으면 업로드가 없어도 대시보드는 200입니다.

<!-- docs-uat: id=devsecops-dashboard-days-422 kind=api auth=admin url=/v1/dashboard/devsecops?days=31 expect=status:422 tier=nightly -->
- `days`가 1~30을 벗어나면 422입니다.

<!-- docs-uat: id=iso18974-evidence-org-200 kind=api auth=admin url=/v1/dashboard/evidence/iso-18974 expect=status:200 tier=nightly -->
- 전사 증적은 200입니다.

<!-- docs-uat: id=iso18974-evidence-project-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/evidence/iso-18974 expect=status:200 tier=nightly -->
- 볼 수 있는 프로젝트는 200입니다.

<!-- docs-uat: id=iso18974-evidence-project-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/evidence/iso-18974 expect=status:404 tier=nightly -->
- 없거나 볼 수 없는 프로젝트는 404입니다.

## 근거 업로드 키 {#baseline-keys}

Group Admin은 점검마다 업로드를 근거로 인정할 API 키를 지정합니다. 키는 읽기와
쓰기가 가능하고, 프로젝트를 대상으로 하며, 그 프로젝트의 Group Admin이나 같은
역할을 가진 서비스 계정이 발급한 것이어야 합니다. 요청할 때는 이 키를 쓰는
작업이 기본 브랜치에서 실행되고, 전체를 스캔하며, SARIF를 걸러 내지 않는다는
점도 함께 선언합니다.

`replaces`를 넣어 `POST`하면 이전 지정을 같은 요청에서 해제합니다. 지정을
해제할 때는 `.../baseline-keys/{designation_id}/revoke`로 `POST`하고 JSON 본문에
`reason`을 넣습니다. 해제한 지정도 목록에 남습니다. 키를 읽기 전용으로 좁히면 그 키의 지정이
해제됩니다. 지정한 뒤 만료됐거나 발급자가 역할을 잃은 키는 `valid: false`로
남습니다.

보관한 프로젝트에 새로 지정하면 409입니다. 한 점검에 같은 키를 두 번 지정하거나
같은 지정을 두 번 해제해도 409입니다.

<!-- docs-uat: id=security-check-baseline-422 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sast/baseline-keys expect=status:422 tier=nightly -->
- 본문 없이 지정을 요청하면 422로 거절합니다.

<!-- docs-uat: id=security-check-baseline-revoke-422 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sast/baseline-keys/00000000-0000-0000-0000-000000000000/revoke expect=status:422 tier=nightly -->
- 사유 없이 해제를 요청하면 422로 거절합니다.

## 포털 자체 스캔의 기록 {#self-scan-records}

스캔이 성공하면 보안 검사 실행 기록도 하나 남습니다. 소스 스캔과 SBOM(Software
Bill of Materials) 스캔은 `sca` 검사에, 컨테이너 스캔은 `container` 검사에
남습니다. 이 기록의 출처 값은 `self_scan`이고, 스캔이 끝난 시점의 열린 취약점
건수를 담습니다. 근거 실행으로는 쓰지 않습니다. 실패하거나 취소한 스캔은 기록을
남기지 않습니다.

업그레이드 전에 실행한 스캔은 `scripts/upgrade.sh`가 프로젝트마다 마지막으로
성공한 스캔을 한 번 기록합니다. 그보다 앞선 이력은 채우지 않습니다. 다른
방법(Helm, 새 이미지로 `docker-compose up`)으로 업그레이드했다면 마이그레이션 뒤에
이 단계를 직접 실행하세요. 여러 번 실행해도 안전합니다.

<!-- docs-uat: id=security-check-self-scan-backfill kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.backfill_self_scan_runs
# Helm
kubectl exec deploy/<release>-backend -- python -m scripts.backfill_self_scan_runs
```

## 보존 기간 {#retention}

정리 작업은 `worker-security-check`에서 6시간마다 실행합니다.

| 대상 | 보존 기간 |
|---|---|
| 업로드의 결과 행과 정리본 | 같은 도구, 검사 대상, ref에서 완료한 실행 중 최신 `SECURITY_CHECK_RESULT_KEEP_RUNS`(5)개에 들거나 `SECURITY_CHECK_RESULT_RETENTION_DAYS`(90일)가 지나지 않은 동안 |
| 실행 기록과 그 결과 행 | `SECURITY_CHECK_RUN_RETENTION_DAYS`(400일). 위의 최신 실행 결과도 이때 지웁니다. 프로젝트와 검사마다 가장 최근에 성공한 업로드, 가장 최근에 성공한 자체 스캔 기록, 가장 최근에 끝난 실행은 남깁니다 |
| 근거 실행에서 한 번도 보이지 않은 결과 | 마지막으로 보인 뒤 `SECURITY_CHECK_RESULT_RETENTION_DAYS`. 시크릿 결과는 남깁니다 |
| 근거 실행에서 보인 결과 | 마지막으로 보인 뒤 `SECURITY_CHECK_RUN_RETENTION_DAYS` |
| 업로드 거절 건수 | 48시간 |

저장된 결과 행이 가리키는 동안에는 결과를 지우지 않습니다. 근거 판정에 쓰는
실행은 검사 대상이 활성인 동안 지우지 않습니다. 활성이란 그 대상에
`SECURITY_CHECK_TARGET_RETIRE_DAYS`(90일) 안에 근거 실행이 들어왔다는
뜻입니다. 결과 행을 지운 실행은 기록과 심각도별 건수는 남지만 규칙별 집계가
비고 내려받을 정리본이 없습니다.

실행 보존 기간이 결과 보존 기간보다 짧으면 실행 기록과 결과 행 모두 실행 보존
기간에 지웁니다. 설정값이 0이거나 최솟값보다 작아도 무기한 보존이 되지
않습니다. 기본값을 사용하고 경고 로그를 남깁니다.

## 그룹 관리자에게 보내는 경고 {#warnings}

하루에 한 번 실행하는 작업이 프로젝트의 Group Admin에게 인앱 알림을 보냅니다.

- 근거 업로드 키가 14일 안에 만료되거나 근거 키의 조건을 더 이상 충족하지 않을
  때(지정마다 한 번)
- 근거 키의 서비스 계정에 관리자가 없어 키를 교체할 수 없을 때(지정마다 한 번)
- 한 검사의 활성 검사 대상이 `SECURITY_CHECK_TARGETS_WARN`(20)개를 넘거나 7일
  안에 새 대상이 세 개 이상 생겼을 때(상태가 이어지면 7일마다 다시)

검사 대상 경고는 프로젝트의 CI 연동 화면에도 표시합니다. 대개 `scan_target`에
실행마다 달라지는 값이 들어 있다는 뜻입니다.

## 모니터링

`QUEUE_BACKLOG_METRICS_ENABLED`를 켜면 `/metrics`가 이 큐를
`bomlens_portal_broker_queue_backlog{queue="trustedoss.security_check"}`로 보고하고,
적체 알림은 `QUEUE_BACKLOG_ALERT_SECURITY_CHECK_QUEUE_THRESHOLD`를 기준으로
삼습니다. 이 볼륨을 포함해 감시하는 디스크가 `DISK_HARD_LIMIT_PCT`를 넘으면 새
업로드를 503으로 거절합니다.

## 복원 직후

백업 시점에 처리를 기다리던 업로드의 원본은 백업에 없습니다. 해당 실행은
실패로 끝나므로 CI 작업이 다시 업로드해야 합니다.
[백업과 복원](./backup-and-restore.md)을 참고하십시오.
