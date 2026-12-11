---
id: sarif-upload-api
title: SARIF 업로드 API(명세 버전 1)
description: 보안 검사 SARIF 업로드의 요청 필드, 상한, 응답, 버전 규칙입니다.
sidebar_label: SARIF 업로드 API
---

# SARIF 업로드 API(명세 버전 1)

:::note 대상 독자
API를 직접 호출하는 CI 연동을 만드는 사람이 대상입니다. 준비된 템플릿을 쓰려면
[보안 검사 결과 업로드](../ci-integration/sarif-upload.md)를 봅니다.
:::

업로드 API는 BomLens Portal 0.25.0부터 쓸 수 있습니다.

```
POST /v1/projects/{project_id}/security-checks/sarif
Content-Type: multipart/form-data
Authorization: Bearer <API 키 또는 액세스 토큰>
```

API 키는 읽기·쓰기 키여야 하고 키의 범위에 프로젝트가 들어 있어야 합니다. 키
발급자(또는 서비스 계정)는 발급 시점이 아니라 지금 프로젝트 팀에서 Developer 이상의
역할이 있어야 합니다. 로그인한 사용자의 업로드는 기록되지만 근거로 인정되지 않습니다.

## 요청 {#request}

필드를 모두 보낸 뒤 파일 파트 `sarif`를 마지막에 보냅니다. `check_type`보다 먼저 온
파일 파트, 중복 필드, 파일 뒤의 파트는 거절합니다. 모르는 필드 이름은 무시하고
`ignored_fields`에 적습니다. `check_type`, `trigger`, `reported_outcome`의 모르는 값은
거절합니다. 빈 값은 보내지 않은 것으로 봅니다.

| 필드 | 필수 | 값 |
|---|---|---|
| `sarif` | 예 | SARIF 2.1.0, 원문 또는 gzip |
| `check_type` | 예 | `secret_detection`, `sast`, `sca`, `container`, `iac`, `dast` |
| `scan_target` | 아니요 | 검사한 부분의 이름입니다. 정규화한 값이 255자 이하여야 합니다. 사용자 정보(`user@host`)를 넣을 수 없습니다. URL과 모든 `container` 값에서는 쿼리와 프래그먼트를 지웁니다 |
| `commit_sha` | 아니요 | 16진수 40자 또는 64자. PR은 헤드 커밋 |
| `executed_at` | 아니요 | 시간대가 있는 RFC 3339 시각이며 2000-01-01 이후여야 합니다. 파이프라인이 만들어진 시각입니다. 수신 시각보다 뒤면 수신 시각으로 바꿉니다 |
| `trigger` | 아니요 | `pull_request`, `push`, `schedule`, `manual`, `other`(기본) |
| `run_key` | 아니요 | 255자 이하이며 제어 문자를 넣을 수 없습니다. 잡 실행 차수, 대상, 검사를 구분하는 값 |
| `ref` | 아니요 | 255자 이하. `refs/heads/`와 `refs/tags/`는 지웁니다. Git ref로 쓸 수 없는 값은 저장하지 않습니다 |
| `ci_run_url` | 아니요 | 사용자 정보가 없는 `https` URL, 2048자 이하. 서버는 접속하지 않습니다 |
| `reported_outcome` | 아니요 | `passed`, `failed`, `unknown`(기본) |

gzip인지는 파일의 첫 바이트로 판별합니다. 파일 파트의 미디어 타입은 생략하거나
`application/sarif+json`, `application/json`, `application/gzip`,
`application/x-gzip`, `application/octet-stream` 중 하나로 보냅니다. 문서 해시는 압축을
푼 바이트로 구하므로 다시 압축해도 바뀌지 않습니다.

업로드 시점에는 문서가 JSON 객체인지 확인합니다. 나머지는 처리 중에 확인하므로 다음
문서는 접수된 뒤 `failed`로 끝납니다. 올바르지 않은 JSON, 2.1.0이 아닌 SARIF 버전,
run이 없는 문서, `tool.driver.name`이 없는 run, 도구가 둘 이상인 문서입니다.

## 상한 {#limits}

| 항목 | 기본값 | 응답 |
|---|---|---|
| 요청 본문(`SECURITY_CHECK_UPLOAD_MAX_BYTES`) | 10 MiB | 413, `limit_name=upload_bytes` |
| 압축을 푼 문서(`SECURITY_CHECK_DOCUMENT_MAX_BYTES`) | 64 MiB | 413, `limit_name=document_bytes` |
| 필드 파트 수 | 32 | 422 |
| 필드 하나의 크기 | 4 KiB | 413, `limit_name=field_bytes` |
| JSON 중첩 깊이 | 64 | 422 |
| 문서당 run | 20 | 처리 실패 |
| 저장 결과 | run당 25,000건, 문서당 100,000건 | 심각도가 높은 순으로 저장하고 실행은 `truncated` |
| 키 또는 사용자당 분당 업로드 횟수 | 60 | 429와 `Retry-After` |
| 키 또는 사용자당 진행 중인 업로드 | 6 | 429 |
| API 프로세스당 진행 중인 업로드 | 24 | 503 |
| 프로젝트의 처리 대기 실행 | 200 | 503 |
| 본문 수신 시간 | 전체 120초, 데이터 사이 30초 | 408 |

프로세스 자리와 처리 대기 상한의 4분의 1은 근거 업로드 키만 씁니다. 리버스 프록시에는
별도의 본문 상한이 있습니다. [보안 검사 업로드](../admin-guide/security-check-uploads.md)를
봅니다.

## 응답 {#responses}

202(실행을 대기열에 넣음)와 200(같은 `run_key`로 같은 문서를 다시 보냄)의 본문은
같습니다.

```json
{
  "contract_version": 1,
  "run_id": "0b9a3c4e-6f7d-4f0e-9a43-6a2d3c1b8e55",
  "replayed": false,
  "processing_status": "queued",
  "baseline_designated": true,
  "baseline_ineligible_reasons": [],
  "ignored_fields": [],
  "status_url": "/v1/security-check-runs/0b9a3c4e-6f7d-4f0e-9a43-6a2d3c1b8e55"
}
```

처리는 비동기입니다. `processing_status`는 `queued`, `processing`, `completed`,
`failed` 중 하나입니다. `GET {status_url}`은 업로드한 키나 Viewer 이상 사용자의 액세스
토큰으로 호출하며 `processing_error`, `baseline_eligible`, `critical_count`,
`high_count`, `medium_count`, `low_count`, `info_count`, `unknown_count`,
`result_count`, `tool_notification_count`가 더 나옵니다. 호출자가 볼 수 없는 실행은
404입니다. 모르는 응답 필드와 이유 코드는 무시합니다.

<!-- docs-uat: id=sarif-upload-api-run-401 kind=api url=/v1/security-check-runs/00000000-0000-0000-0000-000000000000 expect=status:401 tier=nightly -->
- 토큰 없이 상태를 조회하면 401을 받습니다.

## 오류 {#errors}

오류는 `application/problem+json`입니다. 1~5번은 본문을 읽기 전에 이 순서대로
판정합니다. 본문에서는 선언한 `Content-Length`가 상한을 넘는지 먼저 보고, 다음으로
요청의 미디어 타입을 본 뒤, 파트를 도착하는 순서대로 검사하여 처음 발견한 문제를
돌려줍니다. 409는 본문을 모두 받은 뒤에 판정합니다.

| 순서 | 상태 | 조건 | `type` |
|---|---|---|---|
| 1 | 401 | 인증 정보가 없거나 잘못됐거나 만료·폐기됨 | `about:blank` |
| 2 | 403 | 읽기 전용 키 | `about:blank` |
| 3 | 404 | 호출자에게 보이지 않는 프로젝트 | `about:blank` |
| 4 | 403 | Developer 미만의 역할 | `security-check-role-insufficient` |
| 5 | 429 | 빈도 또는 진행 중 상한 | `security-check-rate-limited` |
| 6 | 413 | 바이트 상한(`limit_name`, `limit_bytes`) | `security-check-payload-too-large` |
| 7 | 415 | 요청 또는 파일 파트의 미디어 타입 | `security-check-unsupported-media-type` |
| 8 | 422 | 필드 값, gzip 스트림, multipart 구성 | `security-check-invalid-field` |
| 8 | 422 | 파트 순서 | `security-check-multipart-order` |
| 8 | 422 | 파트가 너무 많거나 파일이 둘 이상 | `security-check-too-many-parts` |
| 8 | 422 | 중복 필드 | `security-check-duplicate-field` |
| 8 | 422 | JSON 객체가 아닌 문서 | `security-check-not-json-object` |
| 8 | 422 | JSON 중첩이 너무 깊음 | `security-check-nesting-too-deep` |
| 9 | 409 | 보관된 프로젝트 | `security-check-project-archived` |
| 10 | 409 | 같은 `run_key`에 다른 문서(`run_id`) | `security-check-run-key-conflict` |

`about:blank`가 아닌 `type`은 `https://trustedoss.dev/problems/` 뒤에 붙는 값입니다.

서버 용량 문제는 503(`about:blank`)입니다. 진행 중인 업로드가 너무 많거나 디스크가 찬
경우는 본문을 읽기 전에, 프로젝트의 처리 대기가 가득 찼거나 저장에 실패한 경우는
본문을 받은 뒤에 응답합니다. 본문이 너무 느리면 408입니다. 408, 429, 503은 같은
`run_key`로 다시 보내며, 응답에 `Retry-After`가 있으면 그만큼 기다립니다.

## 다시 보내기 {#sending-again}

`run_key`는 프로젝트, 검사, 올린 주체(키 또는 사용자)별로 비교합니다. 같은 문서면
첫 실행을 200으로 돌려주고, 다른 문서면 409입니다. 첫 실행이 서버 쪽 원인으로
실패했다면 같은 문서를 다시 보낼 때 202로 다시 접수합니다. `run_key`가 없으면 업로드할
때마다 새 실행이 생깁니다.

## 근거 실행 {#evidence-runs}

해당 프로젝트와 검사에 지정한 키로 보냈고 도착 시점에도 키가 조건을 충족하며,
`trigger`가 `pull_request`가 아니고, 처리가 끝났고, `executionSuccessful=false`인
invocation이 없고, 잘린 결과가 없고, 모든 run에 `results` 배열이 있으면 근거
실행입니다. 아니면 `baseline_ineligible_reasons`에 이유가 들어갑니다.

| 판정 시점 | 이유 코드 |
|---|---|
| 도착할 때 | `jwt_upload`, `not_designated_key`, `designation_invalid`, `pull_request_trigger` |
| 처리 중(`status_url`에서 확인) | `processing_failed`, `tool_execution_failed`, `truncated`, `results_missing` |

포털 자체 스캔의 기록에는 `self_scan`이 붙습니다. 업로드에는 붙지 않습니다.

근거 실행은 같은 프로젝트, 검사, 도구, `scan_target` 안에서 `executed_at`(없으면 수신
시각) 순서로 비교합니다. 더 오래된 실행은 기록만 하고 새 실행을 대체하지 않습니다.

## 버전 규칙 {#versioning}

선택 필드, 응답 필드, 이유 코드, problem type의 추가와 상한 완화는 버전을 올리지
않습니다. 필드 삭제나 뜻 변경, 필수 필드 추가, 받는 값 축소, 응답 순서 변경, 상한
강화, 근거 조건 변경은 버전을 올리며, 이전 버전은 최소 한 릴리스 동안 받습니다.

## 함께 보기 {#see-also}

- [보안 검사 결과 업로드](../ci-integration/sarif-upload.md)
- [보안 검사 업로드](../admin-guide/security-check-uploads.md)(운영자용)
- [DevSecOps 탭](../user-guide/devsecops.md)
