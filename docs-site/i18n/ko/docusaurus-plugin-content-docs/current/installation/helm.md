---
id: helm
title: Helm으로 Kubernetes에 설치
description: 프로덕션 등급 Helm 차트로 BomLens Portal을 Kubernetes에 배포합니다 — 번들 또는 외부 PostgreSQL·Redis, Ingress TLS, 마이그레이션 Job.
sidebar_label: Helm / Kubernetes
sidebar_position: 3
---

# Helm으로 Kubernetes에 설치

:::note 대상 독자
프로덕션 등급 Helm 차트로 BomLens Portal을 배포하려는 Kubernetes 운영자.
`kubectl`, Helm 3, 기본 클러스터 관리(Ingress, StorageClass, cert-manager)
숙련도를 전제합니다. 단일 호스트를 운영한다면
[Docker Compose 설치](./docker-compose.md)가 더 간단합니다.
:::

Helm 차트(`charts/trustedoss`, 차트 버전 **0.26.0**)는 포털 전체를 배포합니다.
FastAPI 백엔드, Celery 워커와 beat 스케줄러, React 프론트엔드, TLS가 적용된
Ingress, 데이터베이스 마이그레이션 Job을 포함합니다. PostgreSQL과 Redis는
클러스터 내부에 번들(평가용)하거나 외부 관리형 데이터스토어를 가리킬 수
있습니다(프로덕션 권장).

:::caution 레지스트리가 아니라 체크아웃에서 설치합니다
차트는 아직 레지스트리에 발행하지 않았습니다. 그래서 `oci://` 설치 경로가
없습니다. 저장소를 클론한 뒤 작업 트리에서 차트를 설치하십시오. 아래 명령이
그렇게 되어 있습니다.

차트의 `appVersion`은 이제 포털 릴리스를 따라갑니다. 따라서 기본 설치에서도
`image.tag`를 따로 지정하지 않아도 현재 이미지를 받습니다. 레지스트리 발행에는
`chart-vX.Y.Z` 태그와 패키지 공개 설정이 한 번 필요하고, 그것이
[이슈 #81](https://github.com/bomlens/bomlens-portal/issues/81)의 남은 절반입니다.
:::

:::info 취약점 매칭은 차트 내장
워커 파드는 Trivy DB를 포함하며 `ghcr.io/aquasecurity/trivy-db`에서(또는 `env.trivy.dbRepository` 미러에서) 다운로드·갱신합니다. 외부 취약점 엔진은 필요하지 않습니다. [취약점 데이터 (Trivy DB)](../admin-guide/vulnerability-data.md) 참조.
:::

## 차트가 배포하는 것

| 워크로드 | 종류 | 비고 |
|---|---|---|
| backend | Deployment | FastAPI API. `AUTO_MIGRATE=false`이며 마이그레이션은 Job이 수행합니다. |
| worker | Deployment (+ 선택적 HPA) | Celery 워커 (cdxgen / scancode / Trivy). |
| worker-engine | Deployment, Role, ServiceAccount, NetworkPolicy | BomLens 엔진 워커이며 기본으로 켜져 있습니다(`worker.engine.enabled`). 엔진 컨테이너마다 Job을 하나씩 만듭니다. [Helm의 엔진](../admin-guide/dynamic-scan-executor.md#engine-helm)을 봅니다. |
| beat | Deployment (replicas: 1) | Celery 스케줄러. 싱글턴입니다. |
| frontend | Deployment | nginx 위 React SPA (`:8080`). |
| postgres | StatefulSet | 선택적 번들 (`postgres.bundled`). |
| redis | Deployment | 선택적 번들 (`redis.bundled`). |
| migrate | Job (pre-install / pre-upgrade 훅) | owner 역할로 `alembic upgrade head`. |
| ingress | Ingress | cert-manager TLS; API + SPA 라우팅. |
| worker-security-check | Deployment | SARIF 업로드를 처리하고 백업과 복원을 실행합니다. [보안 검사 결과 업로드](../admin-guide/security-check-uploads.md)를 봅니다. |
| security-checks | PersistentVolumeClaim | 업로드한 보안 검사 파일을 저장하며 backend와 `worker-security-check`가 함께 씁니다. |
| backups | PersistentVolumeClaim | 백엔드와 보안 검사 작업자가 함께 쓰는 백업 볼륨(`BACKUPS_ROOT`). [Helm 설치의 백업](../admin-guide/backup-and-restore.md#helm)을 봅니다. |
| worker-scan | NetworkPolicy (`networkPolicy.enabled`일 때 적용되며, 기본 엔진에 필요함) | 스캔 워커의 외부 연결 제한. [네트워크 정책](#network-policy)을 봅니다. |
| backend | ServiceMonitor (선택, 기본 꺼짐) | Prometheus Operator 수집 대상. [지표](#metrics)를 봅니다. |

## 사전 요구사항

- 네임스페이스와 워크로드를 생성할 권한이 있는 Kubernetes 클러스터와 `kubectl`
  컨텍스트.
- Helm 3.
- **인그레스 컨트롤러**(차트 기본 클래스는 `nginx`).
- 기본 TLS 구성을 위한 `letsencrypt-prod` 이름의 `ClusterIssuer`가 있는
  **cert-manager**(`ingress.annotations`로 재정의 가능).
- 공유 스캔 워크스페이스와 Trivy 데이터베이스 캐시용 **`ReadWriteMany`
  StorageClass**(`workspace.persistence.storageClassName`,
  `trivyCache.persistence.storageClassName`). 기본 BomLens 엔진은 컨테이너를
  아무 노드에서나 Job으로 실행하므로 두 볼륨은 영속적이고 공유 가능해야 하며,
  차트는 이 둘에 `emptyDir`을 쓰는 설정을 거부합니다.
- **NetworkPolicy를 집행하는 CNI**(Calico, Cilium 등). 기본 엔진에는
  `networkPolicy.enabled: true`가 필요하며, CNI가 이를 집행하는지 차트는 확인할
  수 없습니다. 집행하지 않는 CNI(예: 기본 설치 상태의 flannel)에서는 정책이
  받아들여지기만 하고 효과가 없어, 네트워크가 없어야 하는 엔진 Job이 격리되지
  않습니다. CNI가 NetworkPolicy를 집행하는지 확인하고, 네트워크가 없는 Job이
  클러스터 밖으로 연결할 수 없는지 시험하십시오.
  [엔진 워커 권한의 한계](../admin-guide/dynamic-scan-executor.md#engine-helm)를 참고하십시오.
- **Pod Security `baseline` 이하의 제한**을 적용한 네임스페이스. 엔진의 1단계는
  일부 권한을 가진 root로 실행되는데 `restricted`는 이를 거부합니다.
- `networkPolicy.workerEngine.apiServerEgress`에 넣을 Kubernetes API 서버의 주소와
  포트. `kubectl get endpoints kubernetes`로 확인합니다.

엔진 대신 기존 방식(in-process) 엔진을 쓰면 마지막 세 항목은 필요 없습니다.
[기존 방식 엔진 유지](../admin-guide/dynamic-scan-executor.md#engine-helm)를 참고하십시오.

## 설치 전 차트 검증

배포 전에, 클러스터 없이 in-repo 차트를 로컬에서 렌더링하여 values·템플릿
오류를 잡습니다(Helm 3+, 저장소 루트에서 실행):

<!-- docs-uat: id=helm-chart-validate kind=shell ctx=host expect=exit:0 tier=nightly -->
```bash
SECRET=$(openssl rand -hex 32)
HMAC_SECRET=$(openssl rand -hex 32)
GITHUB_APP_KEY=$(openssl rand -base64 32 | tr '+/' '-_')
helm lint charts/trustedoss \
  --set env.secret.secretKey="$SECRET" \
  --set env.secret.apiKeyHmacSecret="$HMAC_SECRET" \
  --set env.secret.githubAppEncryptionKey="$GITHUB_APP_KEY" \
  --set postgres.auth.password=throwaway \
  --set ingress.host=trustedoss.example.com \
  --set networkPolicy.enabled=true \
  --set 'networkPolicy.workerEngine.apiServerEgress[0].to[0].ipBlock.cidr=10.0.0.1/32' \
  --set 'networkPolicy.workerEngine.apiServerEgress[0].ports[0].port=6443'
helm template trustedoss charts/trustedoss --namespace trustedoss \
  --set env.secret.secretKey="$SECRET" \
  --set env.secret.apiKeyHmacSecret="$HMAC_SECRET" \
  --set env.secret.githubAppEncryptionKey="$GITHUB_APP_KEY" \
  --set postgres.auth.password=throwaway \
  --set ingress.host=trustedoss.example.com \
  --set networkPolicy.enabled=true \
  --set 'networkPolicy.workerEngine.apiServerEgress[0].to[0].ipBlock.cidr=10.0.0.1/32' \
  --set 'networkPolicy.workerEngine.apiServerEgress[0].ports[0].port=6443' \
  >/dev/null
```

`helm lint`는 차트 구조 문제를 보고하고, `helm template`은 최소 필수 values로
모든 매니페스트를 완전히 렌더링하므로 0이 아닌 종료 코드는 차트가 설치되지
않음을 뜻합니다. 여기 `--set` 값은 일회용이며, 실제 설치는 아래에서 본인의
시크릿을 사용합니다. 차트는 BomLens 엔진을 기본으로 실행하며
`networkPolicy.enabled`와 `networkPolicy.workerEngine.apiServerEgress` 없이는
렌더를 거부하므로 두 값을 함께 설정합니다. `10.0.0.1/32`는 렌더만 통과시키는
자리표시자 주소입니다.

## 빠른 시작 (번들 데이터스토어, 평가용)

PostgreSQL과 Redis를 클러스터 내부에서 실행합니다. 빠르게 띄울 수 있지만
프로덕션 데이터에는 **권장하지 않습니다**.

차트는 BomLens 엔진을 기본으로 실행하므로 먼저 Kubernetes API 서버의 주소를
알려 주어야 합니다. 주소는 `kubectl get endpoints kubernetes`로 확인합니다.

<!-- docs-uat: id=helm-api-server-address kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
kubectl get endpoints kubernetes
```

확인한 주소와 포트를 values 파일(여기서는 `values.engine.yaml`)에 넣습니다.

```yaml
networkPolicy:
  enabled: true
  workerEngine:
    apiServerEgress:
      - to:
          - ipBlock:
              cidr: 10.0.0.1/32      # 위 명령으로 확인한 주소
        ports:
          - port: 6443               # 위 명령으로 확인한 포트
            protocol: TCP
```

<!-- docs-uat: id=helm-install-bundled kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
git clone https://github.com/bomlens/bomlens-portal.git && cd bomlens-portal
helm install trustedoss ./charts/trustedoss \
  --namespace trustedoss --create-namespace \
  -f ../values.engine.yaml \
  --set fullnameOverride=bomlens-portal \
  --set env.secret.secretKey="$(openssl rand -hex 32)" \
  --set env.secret.apiKeyHmacSecret="$(openssl rand -hex 32)" \
  --set env.secret.githubAppEncryptionKey="$(openssl rand -base64 32 | tr '+/' '-_')" \
  --set postgres.auth.password="$(openssl rand -hex 24)" \
  --set ingress.host=trustedoss.example.com \
  --set env.corsAllowedOrigins=https://trustedoss.example.com
```

`trustedoss.example.com`을 자신의 호스트명으로 바꾸고, 해당 호스트의 DNS가 인그레스
컨트롤러를 가리키는지 확인하십시오. `-f` 경로는 `values.engine.yaml`이 체크아웃
옆에 있다고 가정하므로, 파일을 저장한 위치에 맞게 바꾸십시오.

설치가 거부되면 메시지가 빠진 값을 한꺼번에 나열합니다. 엔진 없이 시작하려면
`values.engine.yaml` 없이 [기존 방식 엔진 유지](../admin-guide/dynamic-scan-executor.md#engine-helm)의
폴백 값 세 개를 쓰십시오.

:::note 엔진을 허용하는 네임스페이스가 필요합니다
`--create-namespace`는 Pod Security 라벨이 없는 네임스페이스를 만듭니다. 클러스터가
기본으로 `restricted`를 강제한다면, 엔진이 스캔을 실행하기 전에 네임스페이스에
`baseline` 라벨(`pod-security.kubernetes.io/enforce=baseline`)을 붙이십시오.
:::

`networkPolicy`를 켜면 worker-scan용 정책도 함께 켜집니다. 차단되는 대상은
[스캔 워커용 네트워크 정책](#network-policy)을 참고하십시오.

:::caution 번들 데이터스토어는 평가용입니다
클러스터 내부 PostgreSQL과 Redis는 기본값이 소박하고 단일 레플리카입니다. 시험
이상의 용도라면 외부 관리형 데이터스토어(아래)를 사용하십시오.
:::

:::note 리소스 이름
차트 이름이 아직 `trustedoss`라서 `fullnameOverride`를 지정하지 않으면 모든 오브젝트 이름이 `<릴리스>-trustedoss-<구성요소>` 형태가 됩니다(예: 릴리스 이름이 `portal`이면 `portal-trustedoss-backend`). `fullnameOverride=bomlens-portal`을 지정하면 `bomlens-portal-backend`, `bomlens-portal-worker-scan`처럼 짧아집니다. 최초 설치 때 정하고 업그레이드 때도 같은 값을 유지하십시오. 나중에 바꾸면 오브젝트 이름이 바뀌고 Deployment 셀렉터는 변경할 수 없어 업그레이드가 실패합니다. 0.27.0 이전 안내는 `fullnameOverride=trusca`를 제시했습니다. 그렇게 설치한 곳은 `trusca`를 그대로 유지하고, 이 페이지의 명령에서도 `trusca-backend`, `trusca-migrate`를 씁니다.
:::

## 첫 관리자 만들기 {#first-admin}

새로 설치하면 로그인할 사용자가 없습니다. 백엔드 파드가 `Ready`가 되면 첫 슈퍼
관리자를 만드십시오. 비밀번호는 표준 입력으로 전달하므로 파드의 프로세스 인자나
셸 기록에 남지 않습니다. 아래 명령은 `fullnameOverride=bomlens-portal`과 bash를 전제로
합니다.

<!-- docs-uat: id=helm-create-super-admin kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
read -r -p '관리자 이메일: ' ADMIN_EMAIL
read -r -s -p '관리자 비밀번호(12자 이상): ' ADMIN_PASSWORD; echo
printf '%s' "$ADMIN_PASSWORD" | kubectl -n trustedoss exec -i deploy/bomlens-portal-backend -- \
  sh -c 'ADMIN_PASSWORD="$(cat)" ADMIN_EMAIL="$1" python -m scripts.create_super_admin' sh "$ADMIN_EMAIL"
unset ADMIN_PASSWORD
```

같은 이메일로 다시 실행하면 계정을 그대로 두고 활성 상태로 되돌립니다. 비밀번호는
바꾸지 않습니다.

## 프로덕션(외부 관리형 데이터스토어 권장)

클러스터 내부 번들 대신 PostgreSQL은 Cloud SQL / RDS, Redis는 Memorystore /
ElastiCache를 권장합니다. values 파일을 제공하십시오.

```yaml
# values.prod.yaml
fullnameOverride: bomlens-portal
postgres:
  bundled: false
redis:
  bundled: false
env:
  database:
    url: postgresql+asyncpg://app:***@cloudsql-proxy:5432/trustedoss
    # DDL/owner 역할을 런타임 역할과 분리하는 경우:
    ownerUrl: postgresql+asyncpg://owner:***@cloudsql-proxy:5432/trustedoss
  redis:
    url: redis://memorystore:6379/0
  secret:
    # 여섯 개 키를 모두 담은 사전 생성 Secret (아래 참고)
    existingSecret: trustedoss-prod-secrets
  corsAllowedOrigins: https://trustedoss.example.com
ingress:
  host: trustedoss.example.com
networkPolicy:
  enabled: true
  workerEngine:
    apiServerEgress:                  # `kubectl get endpoints kubernetes`의 값
      - to:
          - ipBlock:
              cidr: 10.0.0.1/32
        ports:
          - port: 6443
            protocol: TCP
    externalDatastoreEgress: &datastores   # PostgreSQL과 Redis가 있는 곳
      - to:
          - ipBlock:
              cidr: 10.20.0.5/32
        ports:
          - port: 5432
            protocol: TCP
      - to:
          - ipBlock:
              cidr: 10.20.0.6/32
        ports:
          - port: 6379
            protocol: TCP
  workerScan:
    externalDatastoreEgress: *datastores
```

BomLens 엔진이 기본으로 켜져 있어 블록 끝에 `networkPolicy` 절이 있습니다. 외부
데이터스토어에는 `externalDatastoreEgress` 목록이 둘 다 필요합니다. 하나는
worker-scan용, 하나는 엔진 워커용입니다. 기존 방식(in-process) 엔진을 쓰려면 이
절을 빼고 폴백 값 세 개를 설정하십시오.

```yaml
env:
  scan:
    engine: inprocess
    containerEngine: inprocess
worker:
  engine:
    enabled: false
```

두 경로는 [Helm의 엔진](../admin-guide/dynamic-scan-executor.md#engine-helm)에서
설명합니다.

### 기동 시 데이터베이스 역할 확인 {#database-role-check}

백엔드는 기동할 때 PostgreSQL에 지금 접속한 역할이 무엇을 할 수 있는지 묻고 그 결과를
기록합니다.

- `db.role.separation.active`: 런타임이 행을 읽고 쓰는 것까지만 할 수 있습니다.
  `env.database.ownerUrl`을 따로 두는 이유가 이것입니다. 백엔드가 장악되더라도 감사
  트리거를 지우거나 테이블을 바꿀 수 없습니다.
- `db.role.separation.missing`: 런타임은 DDL까지 수행할 수 있습니다. `env.database.url`이
  소유 역할을 가리키면 이렇게 나오며, 이것도 지원하는 단일 역할 배포입니다. 분리하고
  싶다면 무엇을 바꿔야 하는지 메시지에 담겨 있습니다.

이 확인은 역할 이름이 아니라 권한을 묻습니다. 그래서 DML 전용 역할의 이름이
`trustedoss_app`이 아닌 데이터베이스도 올바르게 판정됩니다.

두 번째 경우를 경고가 아니라 기동 실패로 다루려면 `REQUIRE_DB_ROLE_SEPARATION=true`를
설정합니다. 단일 역할도 지원하는 구성이라 기본값은 꺼짐이며, 분리가 필수인 곳에서만
켜십시오. 권한을 판정할 수 없으면 통과시키지 않고 막습니다.

:::note 예전 버전의 기동 거부
이전 버전은 `DATABASE_URL_APP`이 설정돼 있는데 접속한 역할이 `trustedoss_app`이
아니면 무조건 기동을 거부했습니다. 차트는 그 키를 언제나 쓰기 때문에, `values.yaml`이
권하는 구성인 단일 역할 외부 데이터베이스가 뜨지 못했습니다. 게다가 오류 메시지는
쿠버네티스에는 있지도 않은 `docker-compose` 배선을 확인하라고 안내했습니다.
:::

설치합니다.

<!-- docs-uat: id=helm-install-prod kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
helm install trustedoss ./charts/trustedoss \
  --namespace trustedoss --create-namespace \
  -f values.prod.yaml
```

:::warning Secret 구성은 필수입니다
`env.secret.existingSecret`을 설정하면 차트는 자체 Secret을 렌더링하지
**않습니다**. 참조하는 Secret은 여섯 개 키를 모두 담아야 하며, 그렇지 않으면 파드가
시작되지 않습니다.

- `DATABASE_URL_APP`
- `DATABASE_URL_OWNER`
- `REDIS_URL`
- `SECRET_KEY` (최소 32자)
- `API_KEY_HMAC_SECRET` (최소 32자, `SECRET_KEY`와 독립된 값. 두 값을 같게
  두지 마십시오)
- `GITHUB_APP_ENCRYPTION_KEY` (무작위 32바이트를 URL-safe base64로 인코딩한 값,
  `SECRET_KEY`와 독립된 값. 저장된 자격증명을 모두 이 키로 암호화합니다.
  [암호화 키 교체](../admin-guide/encryption-key-rotation.md) 참고)

`existingSecret`을 설정하지 않으면 `env.secret.secretKey`,
`env.secret.apiKeyHmacSecret`, `env.secret.githubAppEncryptionKey` 셋 모두 차트
자체가 요구하는 필수 입력값입니다. 뒤의 두 값이 비어 있으면 `secretKey`에서
유도하지 않고 릴리스 렌더링 자체가 실패합니다. `secretKey`와
`apiKeyHmacSecret`은 각각 `openssl rand -hex 32`로, `githubAppEncryptionKey`는
`openssl rand -base64 32 | tr '+/' '-_'`로 따로 생성하십시오.
:::

:::note 프로덕션 CORS
`env.corsAllowedOrigins`는 SPA를 제공하는 정확한 오리진을 **열거**해야 합니다.
프로덕션에서 와일드카드는 금지합니다. 브라우저가 사용할 모든 scheme + host를 나열하십시오.
:::

### 관리형 클라우드 데이터스토어 없이 고가용성 구성하기 {#self-hosted-ha}

위 예시는 관리형 Postgres/Redis(Cloud SQL, RDS, Memorystore, ElastiCache)를
전제합니다. 대신 자체 클러스터에 셀프호스팅한다면, 이 차트가 번들로 제공하는
Postgres(단일 Pod, 복제 없음)와 Redis(단일 Pod, Sentinel/Cluster 없음)는 그
자체로 고가용성 구성이 아닙니다. 위 "빠른 시작" 절과 마찬가지로 평가·소규모
설치용입니다. 이 차트는 Postgres/Redis 클러스터링 자체를 구현하지 않습니다.
리더 선출, WAL 스트리밍, 장애 조치, 백업 조율은 그 자체로 하나의 오퍼레이터가
맡을 몫이고, Helm 차트 안에 오케스트레이터를 다시 만드는 것은 이 프로젝트의
범위 밖입니다. 대신 각 데이터스토어를 이미 존재하는 전용 K8s 오퍼레이터
아래에서 돌리고, 관리형 클라우드 예시와 똑같이 `bundled: false`로 이 차트가
그 Service를 가리키게 하십시오.

- **Postgres**: [CloudNativePG](https://cloudnative-pg.io/)나
  [Zalando postgres-operator](https://github.com/zalando/postgres-operator)
  모두 하나의 Service 이름 뒤에서 자동 장애 조치가 되는 primary + replica
  구성을 제공합니다. `env.database.url`(권한 분리를 쓴다면
  `env.database.ownerUrl`도)을 Cloud SQL/RDS 대신 그 Service로 가리키면
  나머지 values 파일은 그대로입니다.
- **Redis**: Sentinel이나 Cluster 모드 배포(예: `sentinel.enabled: true`를
  쓴 [Bitnami `redis` 차트](https://github.com/bitnami/charts/tree/main/bitnami/redis)나
  Redis Cluster)는 클라이언트에게 보이는 주소 하나 뒤에서 장애 조치를
  제공합니다. `env.redis.url`을 같은 방식으로 그곳에 가리키십시오.

어느 쪽이든 `postgres.bundled: false` / `redis.bundled: false`를 설정해
이 차트가 자체 데이터스토어 오브젝트를 렌더링하지 않고 오퍼레이터가 관리하는
쪽에 전적으로 맡기게 하십시오.

#### 공유하는 Redis 인스턴스 자체가 단일 장애 지점 아닌가? {#redis-blast-radius}

여기서 Redis는 한 번에 네 가지 역할을 맡습니다. Celery 브로커, Celery 결과
백엔드, 요청 rate limiter, WebSocket 연결 레지스트리(`core/ws_registry.py`)가
모두 하나의 `env.redis.url`을 거칩니다. 이걸 여러 Redis 인스턴스·인덱스로
나눌 가치가 있는지는 장애 상황에서 각 역할이 실제로 어떻게 되는지에 달려
있으므로, 추측 대신 현재 사실을 그대로 적습니다.

- rate limiter와 로그인 스로틀은 이미 Redis 오류에서 **fail open** 합니다
  (`core/ratelimit.py`, `core/login_throttle.py`,
  `core/redis_degradation.py`). Redis에 닿지 못한 요청은 거부되지 않고
  통과되며, 이 완화 상태는 로그로 남고(중복 제거) `/health/ready`에도
  노출됩니다. 이 영역의 장애는 rate limiting을 잃을 뿐 가용성을 잃지
  않습니다.
- Celery(스캔·알림·백업 태스크)는 브로커가 실제로 필요합니다. 장애가 나면
  Redis가 복구될 때까지 태스크 디스패치가 멈춥니다. 이는 Redis 인스턴스를
  둘로 나눠도 달라지지 않습니다. 브로커의 역할 자체가 Redis이기 때문입니다
  (이 차트는 다른 브로커를 지원하지 않습니다).
- WebSocket 연결 레지스트리(`core/ws_registry.py`)도 **fail open**
  합니다([이슈 #458](https://github.com/bomlens/bomlens-portal/issues/458)).
  새 연결은 거부되지 않고 받아들여지므로, 실시간 스캔 진행률 스트리밍도
  여기서 Redis를 쓰는 다른 것들과 마찬가지로 장애 동안 계속 동작합니다.
  다만 이쪽의 트레이드오프는 더 좁습니다: 사용자당/전체 연결 수 상한이
  장애가 지속되는 동안 적용되지 않아, Redis에 닿지 않는 동안은 클라이언트가
  무제한으로 소켓을 열 수 있습니다. 이건 의도적으로 받아들인 선택입니다
  (자연히 복구되고 운영자에게 보이는 장애 쪽을, 같은 기간 동안 모든
  사용자의 실시간 기능이 완전히 막히는 쪽보다 우선함), rate limiter의
  방식을 그대로 옮겨온 게 아닙니다. 전체 근거는 해당 모듈 자체의 docstring을
  참고합니다.

이런 사실을 바탕으로, 이 세 가지 역할을 위해 Redis를 별도 인스턴스로
나누는 일은 지금 이 차트가 떠안지 않습니다. 그건 새로운 인프라 표면
(프로비저닝·모니터링·장애 조치까지 챙겨야 할 두 번째 데이터스토어)이고,
그 대가로 얻는 것은 일시적으로 남용 방지 장치 하나가 풀리는 정도이지
데이터 유실이나 파이프라인 정지, 기능 자체가 멈추는 문제가 아닙니다.

## 마이그레이션 동작 방식

Helm `pre-install` + `pre-upgrade` 훅 Job이 **owner** DB 역할
(`DATABASE_URL_OWNER`)로 `alembic upgrade head`를 **한 번** 실행합니다. 애플리케이션
파드는 `AUTO_MIGRATE=false`로 실행되므로 Job이 유일한 마이그레이터입니다.

백엔드 파드는 스키마가 HEAD에 도달할 때까지 `NotReady`(`/health/ready`가 `503`
반환)로 유지되므로, 트래픽은 마이그레이션된 스키마에만 도달합니다. 마이그레이션은
forward-only이며 Job은 절대 다운그레이드하지 않습니다. 번들 케이스의 훅 순서는
Secrets → Postgres Service / StatefulSet → 마이그레이션 Job이며, Job의 init
컨테이너는 alembic 실행 전 Postgres가 연결을 받을 때까지 대기합니다.

## 업그레이드

<!-- docs-uat: id=helm-upgrade kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
git -C bomlens-portal pull && git -C bomlens-portal checkout <새-태그>
helm upgrade trustedoss ./bomlens-portal/charts/trustedoss \
  --namespace trustedoss \
  -f values.prod.yaml
```

pre-upgrade 마이그레이션 Job이 새 파드 롤아웃 전에 새 스키마를 적용합니다.
마이그레이션은 forward-only이므로 업그레이드 전에 데이터베이스를 백업하십시오.
[백업 및 복원](../admin-guide/backup-and-restore.md)을 참고하십시오.

:::warning 기존 릴리스를 기본 엔진으로 업그레이드할 때
이 차트 버전은 BomLens 엔진을 기본으로 실행하므로, 엔진 값을 설정하지 않은
설치본에 `helm upgrade`를 실행하면 값을 제공하기 전까지 실패합니다.
`--reuse-values`도 마찬가지입니다. 이전 values에 새 기본값이 없기 때문입니다.
엔진 값(`networkPolicy.enabled`, `networkPolicy.workerEngine.apiServerEgress`, 외부
데이터스토어를 쓴다면 그 규칙도, [Helm의 엔진](../admin-guide/dynamic-scan-executor.md#engine-helm) 참고)을
추가하거나, `env.scan.engine=inprocess`, `env.scan.containerEngine=inprocess`,
`worker.engine.enabled=false`로 기존 방식 엔진을 유지하십시오. 실행 중인 스캔이
없을 때 업그레이드하십시오.

나중에 되돌리려면 엔진 값을 먼저 바꾸고 다시 업그레이드하십시오.
`helm rollback`은 쓰지 마십시오. 엔진 워커가 사라져 큐에 남은 엔진 스캔을 처리할
소비자가 없어집니다.
:::

## 주요 values

전체 표는 [차트 README](https://github.com/bomlens/bomlens-portal/blob/main/charts/trustedoss/README.md)에
있습니다. 가장 자주 설정하는 값은 다음과 같습니다.

| 키 | 기본값 | 용도 |
|---|---|---|
| `image.tag` | `0.26.0` | backend / worker / frontend 이미지 태그(절대 `:latest` 금지). |
| `ingress.host` | `""` | **필수.** 공개 호스트명. |
| `env.corsAllowedOrigins` | `""` | **프로덕션 필수.** 허용 브라우저 오리진(와일드카드 금지). |
| `env.secret.secretKey` | `""` | `SECRET_KEY`(≥32자). `existingSecret`이 없으면 필수. |
| `env.secret.apiKeyHmacSecret` | `""` | `API_KEY_HMAC_SECRET`(≥32자), 저장된 API 키 비밀을 해시하는 전용 키. `existingSecret`이 없으면 필수이며, `secretKey`와 같은 값을 쓰면 안 됩니다. |
| `env.secret.githubAppEncryptionKey` | `""` | `GITHUB_APP_ENCRYPTION_KEY`, 32바이트를 URL-safe base64로 인코딩한 값으로 저장된 자격증명을 암호화하는 키. `existingSecret`이 없으면 필수이며, `secretKey`와 같은 값을 쓰면 안 됩니다. |
| `env.secret.existingSecret` | `""` | 여섯 개 키를 담은 사전 생성 Secret; 차트 Secret을 비활성화. |
| `postgres.bundled` | `true` | `false` → `env.database.*`(외부) 사용. |
| `redis.bundled` | `true` | `false` → `env.redis.url`(외부) 사용. |
| `env.trivy.dbRepository` | `ghcr.io/aquasecurity/trivy-db` | air-gapped 사내 미러로 오버라이드. [Air-gapped 운영](../admin-guide/vulnerability-data.md#air-gapped) 참조. |
| `env.trivy.dbRefreshHours` | `168` | 주간 Trivy DB refresh. 낮추면 신선도↑. |
| `trivyCache.persistence.enabled` | `true` | 백엔드와 작업자가 함께 쓰는 Trivy DB 클레임입니다. 재시작할 때마다 다시 내려받지 않습니다. |
| `trivyCache.persistence.size` | `2Gi` | 지금 DB 크기로는 여유가 거의 없습니다. [Trivy 캐시 크기](#trivy-cache-size)를 봅니다. |
| `workspace.persistence.storageClassName` | `""` | 다중 노드 클러스터의 공유 스캔 볼륨용 RWX 클래스. |
| `worker.scan.replicaCount` | `2` | 파드별 `concurrency`보다 워커 파드 스케일링을 권장. |
| `env.extraEnv` | `{}` | 차트가 이름으로 다루지 않는 런타임 변수. 아래 참고. |
| `env.extraEnvFrom` | `[]` | 직접 만든 Secret을 붙이는 `envFrom` 항목. 아래 참고. |
| `env.extraVolumes` | `[]` | backend와 worker와 beat에 붙는 `volumes` 항목입니다. 사설 인증기관 인증서가 여기로 들어갑니다. |
| `env.extraVolumeMounts` | `[]` | 같은 셋에 붙는 `volumeMounts` 항목입니다. [사설 인증기관](../admin-guide/private-ca.md)을 봅니다. |
| `backups.persistence.storageClassName` | `""` | 백업 볼륨용 RWX 클래스. [Helm 설치의 백업](../admin-guide/backup-and-restore.md#helm)을 봅니다. |
| `backups.persistence.size` | `50Gi` | 백업 볼륨 크기. 대략 (데이터베이스 덤프 + workspace) x 8. |
| `image.backendDigest` / `workerDigest` / `frontendDigest` | `""` | 이미지를 다이제스트로 고정합니다. [이미지 다이제스트](#image-digests)를 봅니다. |
| `metrics.enabled` | `false` | `/metrics`를 켭니다. [지표](#metrics)를 봅니다. |
| `metrics.serviceMonitor.enabled` | `false` | ServiceMonitor를 생성합니다. |
| `networkPolicy.enabled` | `false` | 스캔 워커의 네트워크 접근 범위를 제한합니다. [네트워크 정책](#network-policy)을 봅니다. |

### Trivy 캐시 크기 {#trivy-cache-size}

취약점 DB 파일(`trivy.db`)은 현재 약 1.8 GiB이고 시간이 지나면서 커집니다.
`trivyCache.persistence.size` 기본값 `2Gi`로는 여유가 거의 없으므로, 새로 설치할
때는 `5Gi` 이상으로 지정하십시오.

```yaml
trivyCache:
  persistence:
    size: 5Gi
```

기존 설치에서는 StorageClass에 `allowVolumeExpansion: true`가 있어야 `helm upgrade`로
클레임을 늘릴 수 있고, 없으면 업그레이드가 실패합니다. 먼저 StorageClass를
확인하십시오.

### 업로드 크기 상한 {#upload-limits}

ingress-nginx에서는 큰 파일을 올리는 경로마다 Ingress를 하나씩 더 만듭니다. 그
경로에서만 큰 본문을 받습니다.

| 경로 | `ingress.uploads` 키 | 기본값 | 애플리케이션 상한 |
|---|---|---|---|
| 그 밖의 모든 경로 | (`ingress.annotations`) | `11m` | VEX 가져오기 8 MiB |
| `/v1/projects/{id}/security-checks/sarif` | `securityCheck.bodySize` | `11m` | 10 MiB |
| `/v1/projects/{id}/sbom-ingest` | `sbom.bodySize` | `33m` | 32 MiB |
| `/v1/projects/{id}/source-archive` | `sourceArchive.bodySize` | `101m` | 100 MiB |
| `/v1/admin/backup/restore` | `backupRestore.bodySize` | `10241m` | 10 GiB |

- 애플리케이션 상한(예: `SOURCE_ARCHIVE_MAX_BYTES`)을 올리면 대응하는 `bodySize`도
  올리십시오. `ingress.annotations`의 `proxy-body-size`를 올려도 이 네 경로에는
  적용되지 않습니다.
- 추가 Ingress는 `ingress.annotations`를 복사하므로 접속 허용 대역 같은 접근 규칙이
  함께 적용됩니다. cert-manager 주석과 `server-snippet`은 복사하지 않습니다.
  직접 만든 별도 Ingress에 건 제한은 복사되지 않으며, 더 구체적인 업로드 경로가
  우선합니다. 그런 규칙은 `ingress.annotations`로 옮기거나
  `ingress.uploads.enabled=false`로 설정하십시오.
- 추가 Ingress의 경로는 정규식입니다. 그래서 ingress-nginx는 같은 호스트의 모든
  경로를 정규식으로 처리하며, 직접 만든 다른 Ingress도 포함됩니다.
- `ingress.className`이 비어 있거나 `nginx`가 들어간 경우에만 만듭니다. 다른
  클래스를 쓰면 해당 컨트롤러의 상한을 직접 설정하십시오. Ingress를 하나만 두려면
  `ingress.uploads.enabled=false`로 설정합니다.
- F5 NGINX Ingress Controller를 쓰면 예방 차원에서 `ingress.uploads.enabled=false`로
  설정하십시오(시험하지 않았습니다). 이 컨트롤러는 한 호스트의 Ingress 여러 개를
  병합하지 않습니다.
- `helm upgrade --reuse-values`는 `ingress.uploads`를 가져오지 않습니다.
  `--reset-then-reuse-values`를 쓰거나 values 파일을 지정하십시오.

### 이미지 다이제스트 {#image-digests}

태그는 다른 이미지 내용을 가리키도록 옮길 수 있지만 다이제스트는 그럴 수 없습니다.
이미지마다 다이제스트를 지정하면 차트는 그 이미지를 `repository:tag` 대신
`repository@sha256:...`로 렌더링합니다. 다이제스트가 없는 이미지는 태그를 그대로
씁니다. `workerDigest`는 워커 이미지를 쓰는 beat와 마이그레이션 Job에도 적용되고,
번들 데이터스토어는 `postgres.image.digest`와 `redis.image.digest`를 씁니다.

```yaml
image:
  backendDigest: sha256:<16진수 64자>
  workerDigest: sha256:<16진수 64자>
  frontendDigest: sha256:<16진수 64자>
```

공개된 이미지의 다이제스트는
`crane digest ghcr.io/bomlens/bomlens-portal-backend:0.23.1`(또는
`docker buildx imagetools inspect`)로 확인합니다. `sha256:` 뒤에 소문자 16진수
64자가 오지 않는 값이면 렌더링이 실패합니다.

### 지표 {#metrics}

`metrics.enabled: true`로 설정하면 `env.extraEnv`를 거치지 않고 백엔드의 `/metrics`
엔드포인트(`METRICS_ENABLED`)가 켜집니다. 토큰을 요구하려면 Secret을 만들고
`metrics.token.existingSecret`에 그 이름을 적습니다. 백엔드는 이 값을
`METRICS_TOKEN`으로 읽습니다. Prometheus Operator가 설치되어 있다면
`metrics.serviceMonitor.enabled: true`로 백엔드 Service용 ServiceMonitor를 추가할
수 있고, 이 ServiceMonitor는 같은 토큰을 제시합니다.

<!-- docs-uat: id=helm-metrics-token-secret kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
kubectl -n trustedoss create secret generic trustedoss-metrics \
  --from-literal=METRICS_TOKEN="$(openssl rand -hex 32)"
```

```yaml
metrics:
  enabled: true
  token:
    existingSecret: trustedoss-metrics
  serviceMonitor:
    enabled: true
    labels:
      release: prometheus   # Prometheus가 선택하는 레이블
```

엔드포인트는 꺼져 있는 동안 404를 반환하므로, `metrics.enabled` 없이
`metrics.serviceMonitor.enabled`만 켜면 렌더링이 실패합니다. Ingress가 `/metrics`를
백엔드로 라우팅하므로 Ingress에 닿는 곳이라면 어디서든 이 엔드포인트에 접근할 수
있습니다. 이를 의도한 것이 아니라면 토큰을 설정합니다. 시계열과 그 의미는
[디스크와 시스템 상태](../admin-guide/disk-and-health.md#metrics)에 있고,
[알림](../admin-guide/alerting.md)에 이 시계열용 규칙이 있습니다.

### 스캔 워커용 네트워크 정책 {#network-policy}

기본 BomLens 엔진에는 `networkPolicy.enabled: true`가 필요하므로 기본 설치에서는 이
정책이 켜져 있습니다. 엔진 자체의 정책은 [Helm의 엔진](../admin-guide/dynamic-scan-executor.md#engine-helm)에서
설명합니다.

worker-scan은 cdxgen을 실행하고, cdxgen은 스캔 대상 프로젝트의 빌드 도구를
실행합니다. 즉 포털이 작성하지 않은 코드가 이 파드에서 실행됩니다.
`networkPolicy.enabled: true`로 설정하면 이 파드에 NetworkPolicy가 적용됩니다.
들어오는 연결은 모두 막고, 나가는 연결은 다음으로만 허용합니다.

- 클러스터 DNS(기본값은 `kube-system`의 kube-dns, `networkPolicy.workerScan.dns`)
- 번들 Postgres와 Redis 파드
- 공용 인터넷의 TCP 443, 80, 22, 9418 포트. 사설 대역(RFC 1918), 통신사급 NAT,
  링크 로컬, 루프백 대역은 제외합니다.
- `networkPolicy.workerScan.extraEgress`에 추가한 규칙

제외하는 대역은 사설 주소 공간입니다. 파드, Service, 노드 주소와 클라우드 메타데이터
엔드포인트(169.254.169.254)는 보통 이 안에 있습니다. 공인 주소에 있는 대상은 위
포트로 계속 접근할 수 있고, 관리형 클러스터의 공개 API 엔드포인트(443)도
여기에 해당합니다. 다만 차트의 ServiceAccount는 토큰을 마운트하지 않으므로 워커가
그 엔드포인트에 제시할 자격증명은 없습니다.

**클러스터의 주소 대역을 확인하십시오.** 파드, Service, 노드 주소가 제외 대역
밖에 있으면 인터넷 규칙에 따라 worker-scan이 위 포트로 접근할 수 있습니다. 실제로
쓰는 주소는 다음 명령으로 확인합니다.

<!-- docs-uat: id=helm-cluster-address-ranges kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
kubectl get pods -A -o wide
kubectl get services -A
```

위 목록에 없는 대역을 쓴다면 `networkPolicy.workerScan.internet.ipBlocks`와
`networkPolicy.engineJobs.internet.ipBlocks` 양쪽의 `except`에 추가하십시오. values에
적은 목록은 차트의 목록을 통째로 바꾸므로 기본 항목도 함께 적어야 합니다.

다른 워크로드에는 적용되지 않습니다. 이 정책은 NetworkPolicy를 적용하는 CNI에서만
효과가 있습니다. 적용하지 않는 CNI에서는 정책이 받아들여지기만 하고 아무 동작도
하지 않습니다.

NodeLocal DNSCache를 쓰는 클러스터에서는 파드가 hostNetwork 파드의
169.254.20.10으로 이름을 조회합니다. 이 주소는 DNS 셀렉터에 맞지 않고 인터넷
규칙에서도 제외되므로, `extraEgress`에 `169.254.20.10/32`의 53번 포트(UDP와 TCP)
`ipBlock` 규칙을 추가합니다.

**기본 큐 태스크도 이 정책을 따릅니다.** 기본 설정에서 worker-scan은 기본 큐도
구독하므로(`worker.subscriptions.scan`) 이메일 알림(SMTP 587, 465, 25 포트,
사설 주소의 릴레이인 경우가 많음)이나 티켓·웹훅 전송(내부 호스트인 경우가 많음)
같은 기본 큐 태스크도 실행합니다. 정책을 켜면 이 태스크들은 worker-scan이 메시지를
가져갔을 때만 실패합니다. 정책을 켜기 전에, 기본 큐가 모두 처리된 뒤 worker-scan을
스캔 큐만 구독하도록 줄이거나(차트 README의 "Queue split transition" 참고), SMTP와
티켓·웹훅 호스트를 `extraEgress`에 추가합니다. 정책과 기본 큐 구독이 함께 켜져
있으면 설치 안내문(NOTES)에 경고가 나옵니다.

```yaml
worker:
  subscriptions:
    scan:
      - trustedoss.scan
```

외부 Postgres나 Redis를 쓰면 차트가 그 위치를 알 수 없으므로
`externalDatastoreEgress`에 직접 적습니다. 이 값이 없으면 워커가 데이터베이스에
접속하지 못하게 되는 대신 렌더링이 실패합니다. 사내 패키지 미러는 `extraEgress`에
넣고, air-gapped 클러스터에서는 `internet.enabled: false`로 인터넷 규칙을 뺍니다.

```yaml
networkPolicy:
  enabled: true
  workerScan:
    externalDatastoreEgress:
      - to:
          - ipBlock:
              cidr: 10.20.0.5/32      # Postgres
        ports:
          - port: 5432
            protocol: TCP
      - to:
          - ipBlock:
              cidr: 10.20.0.6/32      # Redis
        ports:
          - port: 6379
            protocol: TCP
    extraEgress:
      - to:
          - ipBlock:
              cidr: 10.30.0.0/24      # 사내 패키지 미러
        ports:
          - port: 8081
            protocol: TCP
```

정책을 켠 뒤 스캔이 의존성을 받지 못하면, 필요한 레지스트리나 소스 호스트가 이
규칙 밖에 있는 것입니다. 그 주소를 `extraEgress`에 추가합니다.

### 차트가 이름으로 다루지 않는 설정 {#extra-env}

위의 키들은 대부분 하나씩 명시되어 있습니다. 차트가 무엇을 지원하는지 분명해지는
대신, 릴리스마다 포털보다 뒤처집니다. `env.extraEnv`와 `env.extraEnvFrom`이 그
나머지를 담당하며, 백엔드·워커·beat 파드에 모두 전달됩니다. 어떤 변수가 있는지는
[환경변수](../reference/env-variables.md)에 정리되어 있습니다.

비밀이 아닌 설정은 `env.extraEnv`에 넣습니다.

```yaml
env:
  extraEnv:
    SCANOSS_ENABLED: "true"
    KEV_REFRESH_ENABLED: "false"      # air-gapped: CISA 피드에 접근할 수 없음
    DISK_HARD_LIMIT_PCT: "98"
    WEBHOOK_RATE_LIMIT: "240/minute"
```

자격증명은 직접 만든 Secret에 넣고 `env.extraEnvFrom`으로 참조합니다.
`extraEnv`에 적은 값은 values 파일에 남고, SMTP 비밀번호나 OAuth 클라이언트
시크릿은 커밋하는 파일에 둘 것이 아닙니다.

<!-- docs-uat: id=helm-extra-env-secret kind=shell ctx=host tier=manual waiver=needs-live-cluster -->

```bash
kubectl create secret generic trustedoss-notifications \
  --from-literal=SMTP_HOST=smtp.example.com \
  --from-literal=SMTP_USER=portal@example.com \
  --from-literal=SMTP_PASSWORD='...' \
  --from-literal=SLACK_WEBHOOK_URL='https://hooks.slack.com/services/...'
```

```yaml
env:
  extraEnvFrom:
    - secretRef:
        name: trustedoss-notifications
```

Helm 설치에서 OAuth 로그인, SMTP·Slack·Teams 알림, 저장소에 포함된 코드 식별
서비스, Jira 연동에 닿는 방법이 이것입니다. 이전에는 Helm 설치에서 이 설정들을
아예 지정할 수 없었고, 그 격차를 메우는 것이 이번 변경입니다.

## 작동 확인

<!-- docs-uat: id=helm-verify-migrate-job kind=manual tier=manual -->
1. 마이그레이션 Job이 완료되었는지 확인합니다.

   ```bash
   kubectl -n trustedoss get jobs
   # trustedoss migrate Job의 COMPLETIONS가 1/1 이어야 합니다.
   ```

<!-- docs-uat: id=helm-verify-pods-ready kind=manual tier=manual -->
2. 모든 파드가 `Running`이고 백엔드 파드가 `Ready`인지 확인합니다.

   ```bash
   kubectl -n trustedoss get pods
   # 백엔드 파드 Ready = /health/ready가 200 반환(스키마 HEAD).
   ```

<!-- docs-uat: id=helm-verify-readiness-probe kind=manual tier=manual -->
3. 클러스터 내부에서 readiness 프로브가 통과하는지 확인합니다.

   ```bash
   kubectl -n trustedoss exec deploy/bomlens-portal-backend -- \
     curl -fsS http://localhost:8000/health/ready
   # → {"status":"ready","redis":"ok"}
   ```

   `redis` 필드는 관측용일 뿐이며 200 응답을 503으로 바꾸지 않습니다.
   `"degraded"`로 나오면 [온콜 런북](../admin-guide/oncall-runbook.md#redis-degraded)을 참고하십시오.

<!-- docs-uat: id=helm-verify-ingress-cert kind=manual tier=manual -->
4. Ingress에 주소와 유효한 인증서가 있는지 확인한 뒤 브라우저에서
   `https://<ingress.host>/`를 열어 로그인합니다.

## 문제 해결

- **백엔드 파드가 `NotReady`에서 멈춤.** 스키마가 HEAD에 도달할 때까지
  `/health/ready`는 `503`을 반환합니다. 마이그레이션 Job 로그를 확인하십시오.

  ```bash
  kubectl -n trustedoss logs job/bomlens-portal-migrate
  ```

  Job 실패는 보통 owner DSN(`DATABASE_URL_OWNER`)에 DDL 권한이 없거나
  데이터베이스에 도달할 수 없다는 의미입니다.

- **기존 Secret 사용 시 파드가 `CreateContainerConfigError`.** 참조 Secret에 여섯 개
  필수 키 중 하나가 없습니다. 확인하십시오.

  ```bash
  kubectl -n trustedoss get secret trustedoss-prod-secrets -o jsonpath='{.data}' | tr ',' '\n'
  # DATABASE_URL_APP, DATABASE_URL_OWNER, REDIS_URL, SECRET_KEY,
  # API_KEY_HMAC_SECRET, GITHUB_APP_ENCRYPTION_KEY 가 있어야 합니다.
  ```

- **다중 노드 클러스터에서 스캔 실패.** 백엔드와 워커가 스캔 워크스페이스를
  공유합니다. `ReadWriteMany` StorageClass가 없으면 워커가 백엔드의 쓰기 내용을
  읽을 수 없습니다. `workspace.persistence.storageClassName`을 RWX
  클래스(nfs / efs / filestore / longhorn)로 설정하십시오.

- **TLS 인증서가 발급되지 않음.** 기본 어노테이션은 `letsencrypt-prod` 이름의
  cert-manager `ClusterIssuer`를 기대합니다. Certificate를 점검하십시오.

  ```bash
  kubectl -n trustedoss describe certificate
  ```

차트 버그를 만나면 [버그 신고 템플릿](https://github.com/bomlens/bomlens-portal/issues/new/choose)으로
이슈를 열어 주십시오.

## 함께 보기

- [Docker Compose로 설치](./docker-compose.md): 단일 호스트 설치
- [업그레이드](./upgrade.md): Docker Compose 업그레이드 경로
- [백업 및 복원](../admin-guide/backup-and-restore.md): 업그레이드 전 백업
- [환경 변수](../reference/env-variables.md): 차트가 매핑하는 모든 설정
- [아키텍처](../reference/architecture.md): 서비스, Trivy DB 라이프사이클, 마이그레이션 모델
- [취약점 데이터 (Trivy DB)](../admin-guide/vulnerability-data.md): air-gapped 운영과 DB refresh
- [하드닝](../admin-guide/hardening.md): 이 차트의 `env.database.*` 분리가 구현하는 L1 데이터베이스 역할 분리 모델
- [Postgres 크기 산정과 커넥션 튜닝](../admin-guide/postgres-tuning.md): 이 차트의 레플리카 수, 번들형/외부형 각각에 맞춘 `max_connections` 산정
- [v0.10.0 릴리스 노트](../release-notes/v0.10.0.md): 차트 0.10.0 breaking changes
