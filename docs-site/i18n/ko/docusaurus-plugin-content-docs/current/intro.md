---
id: intro
title: 소개
description: 오픈소스 SCA와 보안 현황 관리 포털 BomLens Portal. 의존성, 파이프라인 결과, 증적을 자체 호스팅 UI 한곳에서 관리합니다.
sidebar_label: 소개
sidebar_position: 0
slug: /intro
---

# BomLens Portal

BomLens 프로젝트의 자체 호스팅 SCA·DevSecOps 현황 관리 포털, **BomLens Portal**은
Apache-2.0 라이선스의 SCA(Software Composition Analysis) 플랫폼입니다.
CVE 추적, 라이선스 컴플라이언스, SBOM 관리를 한 화면에서 통합 제공하며,
상용 제품과 달리 사용자 수에 따른 라이선스 비용 없이 운영할 수 있습니다.
DevSecOps 현황도 보여 줍니다. CI가 보안 도구의 결과를 SARIF로 업로드하면 포털이
이를 프로젝트별 성숙도와 ISO/IEC 18974 증적으로 정리합니다
([DevSecOps 게이트](./user-guide/devsecops.md)).

## 시작 지점

BomLens Portal이 처음이라면 권장 경로를 따르십시오. 각 단계는 앞 단계를 바탕으로 이어집니다.

1. **5분 안에 체험**: [Quickstart](./quickstart.md)에서 몇 개의 명령으로 데모 데이터셋과 함께 실행합니다.
2. **실제 프로젝트 첫 스캔**: [Quickstart 5단계](./quickstart.md#first-real-scan)에서 데모 스택 그대로 프로젝트를 등록하고 자기 코드를 스캔합니다.
3. **프로덕션으로 이행**: [Docker Compose](./installation/docker-compose.md) 또는 [Helm 차트](./installation/helm.md)를 사용합니다.

설치보다 평가가 먼저라면? 설치나 계정 없이 브라우저에서 읽기 전용 [정적 데모](https://bomlens.github.io/bomlens-portal/demo/)를 둘러보십시오([데모에서 볼 수 있는 것](./installation/live-demo.md#try-the-static-demo)).

## 제공 기능

| 기능 | 설명 |
|---|---|
| 컴포넌트 탐지 | `cdxgen`이 30개 이상의 언어 생태계(npm, Maven, PyPI, Go, Cargo, NuGet, RubyGems 등)에서 패키지를 식별합니다. |
| 라이선스 분류 | 허용 / 조건부 / 금지 3단계, `NOTICE` 파일 자동 생성. 금지 라이선스는 빌드를 차단합니다. |
| 취약점 탐지 | Trivy가 로컬 DB를 통해 NVD + OSV + GHSA + EPSS + KEV와 컴포넌트를 매칭합니다. 주간 DB 갱신 시 새로운 CVE가 자동으로 반영됩니다. |
| 컨테이너 스캔 | Trivy가 컨테이너 이미지의 OS 패키지 CVE를 탐지합니다. |
| SBOM 내보내기 | CycloneDX(JSON / XML) + SPDX(JSON / Tag-Value), byte-stable. |
| SBOM 받기 | 고객 도구가 만든 CycloneDX 또는 SPDX SBOM을 업로드하면, BomLens Portal이 소스를 복제하지 않고 적합성(pass / warn / fail)을 채점하고 CVE를 매칭합니다. |
| CI/CD 통합 | GitHub Action, GitLab CI 템플릿, Jenkinsfile 예제, REST API + API Key. Critical CVE 또는 금지 라이선스 발견 시 빌드 게이트가 `exit 1`을 반환합니다. |
| 워크플로 | 컴포넌트 승인, 추가 전용 감사 로그, 이메일·Slack·Teams 알림. |
| 다국어 | 영어·한국어. UI·오류 메시지·본 문서 모두 지원합니다. |

## 제공하지 않는 기능

- **SAST 스캐너 아님.** 자체 작성한 코드의 정적 분석은 다루지 않습니다. 본 포털은
  제3자 컴포넌트에 집중합니다.
- **취약점 데이터베이스 아님.** Trivy DB를 통해 NVD, OSV, GHSA, EPSS, KEV를
  소비할 뿐, 직접 큐레이션하지 않습니다.
- **기본 배포는 호스팅 SaaS가 아님.** 자체 인프라에서 `docker-compose` 또는 Helm
  차트로 운영합니다. 브라우저에서 여는 읽기 전용 [정적 데모](https://bomlens.github.io/bomlens-portal/demo/)도 있습니다.

## 프로젝트

- **라이선스**: Apache-2.0.
- **소스**: [github.com/bomlens/bomlens-portal](https://github.com/bomlens/bomlens-portal).
- **로드맵**: [`ROADMAP.md`](https://github.com/bomlens/bomlens-portal/blob/main/ROADMAP.md).
- **보안 신고**: [`SECURITY.md`](https://github.com/bomlens/bomlens-portal/blob/main/SECURITY.md).
- **아키텍처 / 결정 기록**: [아키텍처 참고](./reference/architecture.md).
