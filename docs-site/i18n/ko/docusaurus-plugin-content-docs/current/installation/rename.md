---
id: rename
title: BomLens Portal 이름으로 옮기기
description: 제품 이름이 BomLens Portal로 바뀌면서 기존 설치에서 달라지는 것 - 주소, 이미지, 바뀐 설정, 그대로 남는 이름.
sidebar_label: 이름 변경
sidebar_position: 2
---

# BomLens Portal 이름으로 옮기기

BomLens Portal은 0.26.0 릴리스까지 TRUSCA라는 이름을 썼습니다. 0.27.0이 새 이름으로 낸 첫 릴리스입니다. 제품과 데이터, 업그레이드 경로는 그대로이고, 받는 곳과 일부 이름이 바뀝니다.

:::note 대상 독자
0.26.0 이하 버전을 운영하는 운영자, 그리고 포털 이름이 들어간 CI 파이프라인이나 모니터링 규칙을 관리하는 사람.
:::

## 새 주소 {#new-addresses}

| 항목 | 0.26.0까지 | 0.27.0부터 |
|---|---|---|
| 저장소 | `github.com/trustedoss/trusca` | [`github.com/bomlens/bomlens-portal`](https://github.com/bomlens/bomlens-portal) |
| 문서 | `trustedoss.github.io/trusca/` | [`bomlens.github.io/bomlens-portal/`](https://bomlens.github.io/bomlens-portal/) |
| 이미지 | `ghcr.io/trustedoss/trusca-{backend,backend-worker,frontend}` | `ghcr.io/bomlens/bomlens-portal-{backend,backend-worker,frontend}` |
| GitHub Action | `uses: trustedoss/trusca/actions/scan@<tag>` | `uses: bomlens/bomlens-portal/actions/scan@<tag>` |

옛 문서 주소와 옛 이미지 경로는 적어도 2027년 6월까지 유지합니다. 옛 이미지 경로에는 0.26.0까지의 릴리스만 있고, 새 릴리스는 새 경로에만 게시합니다.

## 설치 업그레이드 {#upgrade-an-install}

다른 릴리스와 같이 `scripts/upgrade.sh`를 실행합니다([업그레이드](./upgrade.md) 참고). 스크립트는 백업을 받기 전에 `.env`의 `IMAGE_REGISTRY`를 확인합니다.

- 값이 옛 기본값 `ghcr.io/trustedoss`이면 `ghcr.io/bomlens`로 바꾸고, 바꿨다는 사실을 출력합니다.
- 사내 미러처럼 다른 값이면 그대로 두고, 그 레지스트리에 `bomlens-portal-*` 이미지 세 개가 대상 태그로 있는지 확인합니다. 없으면 백업과 이미지 pull 전에 멈춥니다. 미러에 새 이름으로 이미지를 복사한 뒤 스크립트를 다시 실행합니다.

Kubernetes에서는 차트 기본값이 이미 새 경로를 씁니다. `image.backendRepository`, `image.workerRepository`, `image.frontendRepository`를 직접 지정했다면 새 이름으로 바꿉니다. 차트 이름은 여전히 `trustedoss`입니다([Kubernetes(Helm)](./helm.md) 참고).

## 바뀐 설정과 이름 {#settings-and-names-that-changed}

아래 항목은 0.27.0에서 바뀌었습니다. 옛 이름을 계속 읽는 항목은 이번 릴리스에서만 읽고, 읽을 때 경고를 기록합니다.

- **Prometheus.** 시계열 이름이 `trusca_*`에서 `bomlens_portal_*`로 바뀌었습니다. 옛 시계열을 쓰는 규칙과 대시보드는 오류 없이 더는 일치하지 않습니다. 규칙 파일을 `bomlens-portal-alerts.rules.yml`로 교체합니다([알림](../admin-guide/alerting.md) 참고).
- **인스턴스 ID.** `TRUSCA_INSTANCE_ID` 대신 `BOMLENS_PORTAL_INSTANCE_ID`를 씁니다. 새 변수가 비어 있으면 옛 변수를 읽습니다([환경 변수](../reference/env-variables.md) 참고).
- **컨테이너 레이블.** 엔진 컨테이너와 스캔 사이드카 컨테이너에 `bomlens_portal.*` 레이블이 붙습니다([동적 스캔 실행기](../admin-guide/dynamic-scan-executor.md) 참고).
- **사설 레지스트리 디렉터리.** 마운트 위치가 `/etc/bomlens-portal/registry`입니다([사설 레지스트리](../admin-guide/private-registries.md) 참고).
- **SBOM provenance.** 기본 `builder.id`와 `buildType`이 새 저장소를 가리킵니다. 옛 값을 고정한 검증 정책은 두 값을 모두 받아야 합니다([SBOM 서명 검증](../ci-integration/sbom-signature-verification.md) 참고).
- **이미지 provenance.** 0.26.0까지의 이미지는 옛 저장소 기준으로 검증합니다([릴리스 검증](../ci-integration/release-verification.md#releases-before-the-move) 참고).

포털이 SBOM, SARIF, 보고서, 알림에 쓰는 값에도 새 이름이 들어갑니다. 값마다 바뀐 내용은 [변경 이력](https://github.com/bomlens/bomlens-portal/blob/main/CHANGELOG.md)에 있으니, 이 값을 비교하는 스크립트나 필터가 있다면 확인합니다.

## 그대로 남는 이름 {#names-that-stay}

- **Trusted OSS**는 방법론과 그 샘플의 이름으로 남습니다.
- Helm 차트 `trustedoss`, CI 템플릿의 `TRUSTEDOSS_*` 변수, API 키 접두어 `tos_`, Celery 큐 이름.
- SARIF 템플릿과 GitLab 템플릿의 CI 환경 `trusca-upload`, `trusca-baseline`. 기존 파이프라인과 보호 규칙이 이 이름을 이미 쓰고 있어 바꾸지 않습니다.

## 동작 확인 {#verify-it-worked}

1. `grep IMAGE_REGISTRY .env`가 `ghcr.io/bomlens`나 사내 미러 주소를 출력합니다.
2. `docker-compose -f docker-compose.yml images`가 새 태그의 `bomlens-portal-*` 이미지를 보여 줍니다.
3. 포털의 정보 화면에 업그레이드한 버전이 나옵니다.

## 문제 해결 {#troubleshooting}

- **업그레이드가 "the new image names are not in ..."으로 멈춥니다.** `.env`의 레지스트리가 미러이고, 그 미러에 이름이 바뀐 이미지가 없습니다. `bomlens-portal-backend`, `bomlens-portal-backend-worker`, `bomlens-portal-frontend`를 대상 태그로 미러에 올린 뒤 업그레이드를 다시 실행합니다.
- **업그레이드 뒤 알림이 오지 않습니다.** 규칙이 아직 `trusca_*` 시계열을 가리킵니다. `bomlens-portal-alerts.rules.yml`을 대신 불러옵니다.
- **워크플로가 액션을 찾지 못합니다.** `uses:` 줄을 `bomlens/bomlens-portal/actions/scan@<tag>`로 바꿉니다.

그 밖의 문제는 [버그 신고 양식](https://github.com/bomlens/bomlens-portal/issues/new/choose)으로 이슈를 열어 주십시오.

## 함께 보기 {#see-also}

- [업그레이드](./upgrade.md)
- [릴리스 노트](https://github.com/bomlens/bomlens-portal/releases)
