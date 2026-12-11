---
id: gcp-deploy
title: 데모 호스팅
description: 공개 데모가 어디서 운영되는지(GitHub Pages의 정적 빌드)와 이전 호스팅 인스턴스 및 GCP 런북을 폐기한 이유.
sidebar_label: 데모 호스팅
sidebar_position: 3
---

# 데모 호스팅

공개 데모는 웹 앱의 정적 빌드이며, 이 문서 사이트와 함께 GitHub Pages의
[bomlens.github.io/bomlens-portal/demo/](https://bomlens.github.io/bomlens-portal/demo/)에
게시됩니다. 서버가 없습니다. 화면은 릴리스를 만들 때 캡처한 API 응답으로 동작하므로
운영하거나 백업하거나 초기화할 것이 없습니다. 데모를 만들고 게시하는 과정은
[릴리스 → 정적 데모](../contributor-guide/releasing.md#the-static-demo)에, 데모에서 볼 수
있는 것은 [읽기 전용 데모](live-demo.md#try-the-static-demo)에 있습니다.

정적 데모 이전의 공개 데모는 호스팅 인스턴스였습니다. Hetzner Cloud 서버 한 대에서
자체 호스팅 설치와 같은 `docker-compose.yml` 스택을 읽기 전용 모드와 야간 초기화로
운영했습니다. 이 인스턴스는 2026-12-11에 종료했고, 배포 워크플로도 저장소에서 삭제했습니다.

:::info이 페이지는 GCP 런북을 대체했습니다
이 페이지의 이전 버전은 `terraform/` 모듈로 구동하는 GCP 배포(Cloud Run + Cloud SQL + Memorystore)를 설명했습니다. 워커의 장시간 스캔 프로세스와 공유 워크스페이스 볼륨이 서버리스 런타임에 맞지 않고 예상 비용도 몇 배 높았기 때문에, 이 계획은 출시 전에 폐기되었습니다. Terraform 모듈은 출하된 적이 없으며, 이 저장소에 `terraform/` 디렉토리는 존재하지 않습니다.
:::

## 데모 직접 운영하기 {#running-a-demo-yourself}

다른 사람이 로그인할 수 있는 읽기 전용 인스턴스를 운영하려면 일반 설치([Docker
Compose](docker-compose.md) 또는 [Helm 차트](helm.md))에
[읽기 전용 데모](live-demo.md#run-your-own-read-only-demo)에서 설명하는 읽기 전용 모드와
야간 초기화를 더하세요. 데모 조직은 매일 밤 처음부터 다시 만들어지므로 그 안에서
만든 것은 모두 삭제됩니다. 실제 데이터는 데모 모드 없이 배포하세요.
