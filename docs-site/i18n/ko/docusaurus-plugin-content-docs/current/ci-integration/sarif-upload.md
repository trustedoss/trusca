---
id: sarif-upload
title: 보안 검사 결과 업로드(SARIF)
description: 사용 중인 스캐너의 SARIF 출력을 GitHub Actions, GitLab CI, Jenkins에서 프로젝트의 DevSecOps 탭으로 보냅니다.
sidebar_label: SARIF 결과 업로드
---

# 보안 검사 결과 업로드(SARIF)

BomLens Portal은 여섯 가지 보안 검사의 결과를 프로젝트의
[DevSecOps 탭](../user-guide/devsecops.md)에 기록합니다. 스캐너는 CI에서 실행하고,
업로드 단계가 SARIF 2.1.0 출력을 BomLens Portal로 보냅니다. 이 문서는 GitHub Actions,
GitLab CI, Jenkins 템플릿으로 그 단계를 설정하는 방법을 설명합니다.

업로드 API와 이 템플릿은 BomLens Portal 0.25.0부터 쓸 수 있습니다.

## 스캐너가 쓰는 파일 {#result-files}

스캐너마다 `trustedoss-sarif/`에 검사 이름의 파일 하나를 씁니다.

| 파일 | 검사 |
|---|---|
| `secret_detection.sarif` | 시크릿 탐지 |
| `sast.sarif` | SAST |
| `sca.sarif` | SCA |
| `container.sarif` | 컨테이너 |
| `iac.sarif` | IaC |
| `dast.sarif` | DAST |

원하면 도구의 종료 코드를 `<검사>.exit`에 씁니다. 그러면 실행 기록에 잡의 통과
여부가 표시됩니다. 파일 하나에는 도구 하나의 출력만 담습니다.

## 설정값 {#settings}

| 이름 | 값 |
|---|---|
| `TRUSTEDOSS_API_URL` | BomLens Portal 서버의 기본 URL |
| `TRUSTEDOSS_PROJECT_ID` | 프로젝트 UUID. DevSecOps 탭의 CI 연동 화면에 표시됩니다 |
| `TRUSTEDOSS_API_KEY` | 읽기·쓰기 [API 키](../admin-guide/api-keys.md). PR·MR 잡이 사용합니다 |
| `TRUSTEDOSS_BASELINE_API_KEY` | 업로드가 근거로 인정되는 키. PR·MR 잡이 읽을 수 없는 곳에 둡니다 |
| `TRUSTEDOSS_SCAN_TARGET` | 저장소 전체를 검사하면 비워 둡니다. [나눠서 검사하기](#scan-target) 참고 |

키 발급자(서비스 계정 키는 서비스 계정)는 프로젝트 팀에서 Developer 이상의 역할이
있어야 합니다.

<!-- docs-uat: id=sarif-upload-guide-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sarif expect=status:401 tier=nightly -->
- 유효한 키 없이 업로드하면 401을 받습니다.

## GitHub Actions {#github-actions}

1. [`templates/github-actions-sarif.yml.example`](https://github.com/bomlens/bomlens-portal/blob/main/templates/github-actions-sarif.yml.example)을
   `.github/workflows/trusca-sarif.yml`로 복사합니다.
2. 저장소 변수 `TRUSTEDOSS_API_URL`과 `TRUSTEDOSS_PROJECT_ID`를 추가합니다.
3. `trusca-upload` 환경을 만들고 비밀 `TRUSTEDOSS_API_KEY`를 넣습니다.
4. `trusca-baseline` 환경을 만들고 배포 브랜치를 기본 브랜치로 제한한 뒤 비밀
   `TRUSTEDOSS_BASELINE_API_KEY`를 넣습니다. 이 비밀은 저장소 비밀에 두지 않습니다.
5. 파일에 표시한 자리에 스캐너 단계를 추가합니다.

기본 브랜치가 `main`이 아니면 파일의 `push` 브랜치를 바꿉니다. 포크에서 온 PR은
비밀을 받지 못하므로 결과를 업로드하지 않습니다. 사용하는 GitHub 요금제에서 그
저장소에 환경을 만들 수 없으면 기본 브랜치만 읽을 수 있는 자리가 없습니다. 이때
저장소 비밀에 둔 키를 근거 업로드 키로 지정하면 다른 워크플로도 그 키를 읽을 수
있다는 점을 받아들여야 합니다.

## GitLab CI {#gitlab-ci}

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/bomlens/bomlens-portal/<release-tag>/templates/gitlab-ci.yml'

sast:
  script:
    - ./run-your-scanner.sh   # writes trustedoss-sarif/sast.sarif
  artifacts:
    when: always
    paths: [trustedoss-sarif/]
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'

trusca-sarif:
  extends: .trustedoss-sarif

trusca-sarif-baseline:
  extends: .trustedoss-sarif-baseline
```

업로드 잡은 `.post` 단계에서 실행되며 앞선 잡의 아티팩트를 받습니다. GitLab은 `.post`
잡만으로는 파이프라인을 만들지 않으므로, 위 예시처럼 스캐너 잡마다 MR과 기본 브랜치
rules를 지정합니다.

업로드 잡에는 GitLab Runner 17.3 이상이 필요합니다. 저장소에 커밋된 파일이 업로드되지
않도록 빈 디렉터리에서 시작합니다(`GIT_STRATEGY: empty`). 그보다 낮은 버전의 Runner는
저장소를 체크아웃하며, 이때 업로드 잡은 경고를 남기고 업로드를 건너뜁니다.

변수는 **Settings, CI/CD, Variables**에서 설정합니다. 아래 환경 범위(environment
scope)는 0.26.0 이상의 템플릿에만 적용합니다. 0.25.0 이하에서는 두 키의 범위를
`*`로 둡니다. 범위를 지정하면 잡이 키를 받지 못해 업로드를 건너뜁니다.

| 변수 | 환경 범위 | 플래그 |
|---|---|---|
| `TRUSTEDOSS_API_KEY` | `trusca-upload` | **Masked**. MR 파이프라인이 보호되지 않은 브랜치에서 돌면 Protected로 만들지 않습니다 |
| `TRUSTEDOSS_BASELINE_API_KEY` | `trusca-baseline` | **Protected**와 **Masked** |

기본 브랜치는 보호합니다. 템플릿 잡은 이 환경을 `action: access`로 선언하며, 배포
기록은 생기지 않습니다. 따라서 범위를 지정한 키는 이 잡들에 전달되고 파이프라인의 다른
잡에는 전달되지 않습니다. `.trustedoss-sca`도 `trusca-upload`를 선언하므로
[SCA 잡](./gitlab-ci.md)은 계속 키를 받습니다. 키를 쓰는 잡을 직접 만들었거나
`environment`를 바꾼 잡이 있으면 그에 맞는 범위가 필요합니다. 기본 범위(`*`)로 둔
변수는 그대로 동작하며 모든 잡에 전달됩니다.

- 환경 범위를 지정한 변수는 `rules:`에서 보이지 않습니다. 키 변수를 조건으로 쓰는
  잡은 조건을 바꿔야 하며, 바꾸지 않으면 파이프라인에서 빠집니다.
- 근거 업로드 키 없이 `trusca-sarif-baseline`을 쓰면 `TRUSTEDOSS_API_KEY`로
  업로드합니다. 같은 이름의 변수를 `trusca-baseline` 범위로 하나 더 추가합니다.
  추가하지 않으면 잡이 업로드를 건너뜁니다.
- 환경 범위는 파이프라인을 작성하는 사람을 제한하지 않습니다. 브랜치에서
  `.gitlab-ci.yml`을 고칠 수 있는 사람은 `trusca-upload`를 선언해 Protected가 아닌 키를
  읽을 수 있습니다. Protected 변수는 다른 보호 브랜치와 보호 태그의 파이프라인에도
  전달되므로, 그곳에 푸시할 수 있는 사람을 제한합니다.

## Jenkins {#jenkins}

[`templates/Jenkinsfile.example`](https://github.com/bomlens/bomlens-portal/blob/main/templates/Jenkinsfile.example)을
멀티브랜치 파이프라인에서 사용하고, 파일에 적힌 자격 증명을 등록합니다. 스캐너
단계는 `Preflight` 뒤에 추가합니다. `Preflight`가 `trustedoss-sarif/`를 비웁니다.
업로드는 빌드가 실패해도 빌드 끝에 실행됩니다.

근거로 인정되는 업로드를 하려면 Secret text 자격 증명을 추가하고
`TRUSTEDOSS_BASELINE_CREDENTIAL`에 그 id를 넣습니다. 기본 브랜치가 `main`이 아니면
`TRUSTEDOSS_DEFAULT_BRANCH`를 바꿉니다. Jenkins는 PR 빌드에서 자격 증명을 스스로
숨기지 못합니다. PR에서 Jenkinsfile을 고칠 수 있는 사람은 자격 증명을 읽을 수도
있으므로, 그 빌드를 실행할 수 있는 사람을 제한합니다.

브랜치 소스에서는 PR을 헤드 리비전으로 빌드하도록 설정합니다. 병합 리비전을
빌드하면 빌드 에이전트에만 있는 커밋이 보고됩니다.

## 업로드 단계의 동작 {#behaviour}

- URL, 프로젝트 id, 키 가운데 하나라도 없으면 아무것도 보내지 않고 그렇게
  알립니다.
- 잡을 실패시키지 않습니다. 업로드가 거절되면 서버의 `type`과 `detail`을 담은
  경고를 로그에 남깁니다.
- 408, 429, 503은 `Retry-After`만큼 기다려 최대 세 번 다시 보냅니다. 모든 파일의 요청과
  대기 시간은 합쳐서 `TRUSTEDOSS_UPLOAD_TIME_LIMIT`초(기본 600)를 넘지 않습니다. 같은 실행을
  다시 보내도 실행 기록이 하나 더 생기지 않습니다.
- API 키를 `curl`의 표준 입력으로 넘기므로 키가 프로세스 인자나 로그에 남지
  않습니다.
- `TRUSTEDOSS_API_URL`이 `http`이면 키가 암호화되지 않고 전송되므로 경고를 남깁니다.
- CI 실행 링크는 `https`일 때만 보냅니다.
- PR·MR 잡은 근거 업로드 키를 사용하지 않습니다.
- 기본 브랜치 잡의 키가 해당 검사에 지정돼 있지 않아도 업로드는 되고, 경고를
  남깁니다.

요청 자체는
[`POST /v1/projects/{project_id}/security-checks/sarif`](../reference/sarif-upload-api.md)에서
설명합니다.

## 근거로 인정되는 업로드 {#evidence}

지정한 키로 올린 업로드만 결과가 해결됐다는 근거로 인정됩니다. 프로젝트의
DevSecOps 탭에서 Group Admin이 검사별로
[근거 업로드 키를 지정합니다](../user-guide/devsecops.md#baseline-keys). 서비스 계정
키를 권장합니다. 키를 사용하는 잡이 다음을 모두 지킬 때만 지정합니다.

1. 기본 브랜치에서 실행합니다.
2. 커밋 하나의 변경분이 아니라 저장소나 검사 대상 전체를 검사합니다.
3. 심각도 필터나 무시 파일 없이 SARIF를 만듭니다. 기준을 넘으면 빌드를 실패시키려는
   경우에는 업로드하는 파일과 별도로 검사를 실행합니다.

모든 스캐너의 버전을 고정합니다. 도구 버전을 알 수 없거나 바뀌면, 사라진 결과가
해결된 것인지 도구가 더는 찾지 않는 것인지 구분할 수 없습니다. 시크릿 탐지는 전체
이력을 가져오고 보고서의 값을 가립니다.

## 키를 읽을 수 있는 대상 {#key-access}

업로드와 같은 잡에서 실행되는 스캐너는 그 잡의 키를 읽을 수 있습니다. 신뢰할 수 없는
스캐너는 키가 없는 별도 잡에서 실행해 SARIF 파일을 아티팩트로 넘기고, 두 번째 잡에서
업로드합니다. GitLab에서는 키 변수에
[환경 범위](#gitlab-ci)를 지정하고 그 잡이 해당 환경을 선언하지 않아야 키가 없는 잡이
됩니다. Jenkins에서는 PR 빌드를 다른 빌드가 쓰지 않는 에이전트에서 실행합니다.
BomLens Portal은 업로드에 담긴 키 말고는 보낸 주체를 구별하지 못합니다. 근거 판정을 보호하는
수단은 어떤 잡이 근거 업로드 비밀을 읽을 수 있는지를 CI가 통제하는 것입니다.

## 나눠서 검사하기 {#scan-target}

여러 잡이 서로 다른 대상(매트릭스, 모노레포의 폴더, 여러 이미지나 lockfile)을
검사하면 잡마다 다른 `TRUSTEDOSS_SCAN_TARGET`을 줍니다. 폴더나 이미지 저장소 이름이
그 예입니다. 한 대상의 결과는 다른 대상의 결과를 해결하지 않습니다. 값은 실행마다
같게 유지하고, 빌드 번호나 `?`, `#`을 넣지 않습니다.

```yaml
strategy:
  matrix:
    service: [api, web]
# in the upload step's env:
#   TRUSTEDOSS_SCAN_TARGET: services/${{ matrix.service }}
```
