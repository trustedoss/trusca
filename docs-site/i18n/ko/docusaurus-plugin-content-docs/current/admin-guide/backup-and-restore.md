---
id: backup-and-restore
title: 백업과 복원
description: 자동 백업 스케줄링, 수동 스냅샷 생성, 알려진 정상 백업 디렉터리에서 복원합니다.
sidebar_label: 백업·복원
sidebar_position: 5
---

# 백업과 복원

포털은 두 스크립트를 제공합니다 — `scripts/backup.sh`와 `scripts/restore.sh`. PostgreSQL 데이터베이스와 workspace 볼륨이라는 두 상태 산출물을 다루며, 백업 시점의 Alembic head를 기록한 manifest를 함께 둡니다.

:::note 대상 독자
호스트 `sudo` 권한 보유 `super_admin`. `pg_dump`, `tar`, `cron`에 익숙해야 합니다.
:::

## 백업 내용

v0.10.0 에는 두 디렉터리 명명 형식이 공존합니다.

- **CLI 레거시** — `backups/YYYY-MM-DD-HHMMSS/` (`scripts/backup.sh`와 아래 예시에서 사용).
- **UI / Celery** — `backups/(auto|manual)-YYYYMMDDTHHMMSSZ/` (`apps/backend/tasks/backup.py`와 `/admin/backup` 페이지에서 사용 — prefix가 일일 Celery Beat 잡인지 운영자 클릭인지를 표시). [백업 트리거](#백업-트리거) 섹션이 언급하는 `auto-` 보존 정리는 이 prefix를 키로 동작합니다.

두 형식은 같은 파일(`postgres.sql.gz`, `workspace.tar.gz`, `security-checks.tar.gz`, `manifest.json`)을 담으며 복원할 때 서로 호환됩니다. 복원 스크립트와 UI 복원 엔드포인트가 둘 다 받습니다.

```
backups/2026-05-09-030000/
├── postgres.sql.gz     # pg_dump --clean --if-exists | gzip
├── workspace.tar.gz    # $WORKSPACE_HOST_PATH의 tar -czf
├── security-checks.tar.gz  # 업로드한 보안 검사 결과의 정리본
└── manifest.json       # 타임스탬프, alembic head, db 크기, workspace 경로
```

- **`postgres.sql.gz`** — `--clean --if-exists` 포함 전체 논리적 덤프. 재적용 시 객체를 drop+recreate한 후 데이터 재삽입.
- **`workspace.tar.gz`** — 워커에 `/workspace`로 마운트된 호스트 디렉터리. 스캔별 소스 클론(`<scan_id>/source/`), scancode 라이선스 탐지 출력(`<scan_id>/scancode/scancode.json`), cdxgen SBOM 캐시(`<scan_id>/cdxgen/`)를 포함.
- **`security-checks.tar.gz`**: [보안 검사 결과 업로드](./security-check-uploads.md)의 정리본입니다. 아직 처리하지 않은 업로드가 있는 `incoming/` 디렉터리는 비밀 값이 들어 있을 수 있어 담지 않습니다. UI와 일일 작업에서 시작한 백업은 `worker-security-check`가 실행합니다.
- **`manifest.json`** — `timestamp`, `alembic_head`, `db_size`, `workspace_path`. 복원 스크립트가 라이브 상태와 `alembic_head`를 검증.

포털은 `.env`(비밀값 포함 — 별도 비밀 관리 도구로 보관)와 Traefik의 ACME 상태(Let's Encrypt가 몇 분 내 재발급)는 백업하지 **않습니다**.

## 복구 목표(RPO/RTO) {#recovery-objectives}

**RPO(Recovery Point Objective)**는 이 릴리스가 주기적인 논리 백업만 제공하고 WAL 아카이빙이나 시점 복구(PITR)는 없어서, 지속적 복제가 아니라 백업 주기로 결정됩니다.

- 추가 설정 없이 기본으로 도는 백업은 Celery Beat의 일일 잡(00:00 UTC)뿐입니다. 최악의 경우 다음 예정 백업 직전 시점까지, 즉 RPO는 최대 24시간에 조금 못 미칩니다.
- [cron 레시피](#자동-백업-스케줄링)를 쓰기 부하와 `pg_dump` 소요 시간이 감당할 수 있는 간격으로 추가하면 RPO는 그 간격만큼 좁아집니다(예: 매시간 cron이면 RPO ≤ 1시간).

**PITR을 도입하지 않은 이유.** WAL을 계속 아카이빙하면 RPO를 0에 가깝게 낮출 수 있지만, 이는 아카이브 대상·별도 보존 정책·다른 복원 절차가 필요한 새로운 인프라이고, CLAUDE.md 핵심 규칙 1은 새 데이터스토어 표면을 추가하기 전 명시적이고 문서화된 근거를 요구합니다. 지금까지 그런 필요는 기록된 적이 없습니다. 쓰기 부하가 낮은 배포라면 운영자가 원하는 간격으로 `cron`이 `backup.sh`를 돌리는 것만으로도 RPO를 0에 임의로 가깝게 만들 수 있고, 그보다 더 촘촘한 RPO가 필요하다는 요구도 아직 없었습니다. 이는 빠뜨린 것이 아니라 지금 시점에 의도적으로 선택한 트레이드오프입니다 — "`backup.sh`를 창구 시간을 너무 많이 잡아먹지 않는 선에서 얼마나 자주 돌릴 수 있는가"보다 더 촘촘한 RPO가 실제 배포에서 필요해지면 다시 검토합니다.

**RTO(Recovery Time Objective).** docker-compose 개발 스택(12코어·18GB 호스트)에서 `python -m scripts.seed_demo`로 데모 데이터셋(프로젝트 10개, 데이터베이스 약 12MB)을 채운 뒤 처음부터 끝까지 직접 측정했습니다.

| 단계 | 측정값 |
|---|---|
| `scripts/backup.sh`(DB만 — 이 실행에는 tar로 묶을 workspace가 없었음) | 2초(압축 덤프 36KB) |
| `scripts/restore.sh --confirm`(앱 컨테이너 중지 → DB 복원 → 전체 스택 `up -d` → health 확인) | 33초 |
| 백엔드가 정상 응답을 재개하기까지 | +3초 |

이 데모 규모 데이터베이스를 복원하고 전체 스택을 다시 띄우는 데 처음부터 끝까지 **약 38초**가 걸렸습니다. 이 값은 복원 절차 자체의 실측 하한선입니다 — 이 데이터 크기에서는 컨테이너 중지·기동 오버헤드가 지배적이고, `pg_dump`/`pg_restore` 소요 시간은 실제 데이터베이스 크기에 비례해 늘어납니다. 그러므로 수 GB 규모 `postgres.sql.gz`를 복원해야 하는 운영 환경은 이 수치보다 비례해서 더 오래 걸립니다.

아래 [재해 복구 런북](#재해-복구-런북)은 이 복원 단계 위에 호스트 프로비저닝, DNS, 호스트 외부 저장소 다운로드 시간을 더합니다. 이 부분은 운영자 자신의 인프라와 네트워크에 달려 있어 이 저장소가 일반적으로 잴 수 있는 값이 아닙니다 — 어떤 고정된 수치를 보장으로 받아들이기보다 자신의 실제 프로비저닝·전송 시간에 맞춰 예산을 잡으세요.

## 수동 백업 실행

<!-- docs-uat: id=backup-manual kind=shell ctx=host tier=nightly waiver=backup-restore-roundtrip-executed-by-install-uat -->
```bash
bash scripts/backup.sh
```

출력:

```text
Backup → backups/2026-05-09-030000

✓ wrote backups/2026-05-09-030000/postgres.sql.gz (12M)
✓ wrote backups/2026-05-09-030000/workspace.tar.gz (840M)
✓ wrote backups/2026-05-09-030000/manifest.json (alembic head = 9f1c8d2a3b4e)

Backup complete
  backups/2026-05-09-030000
```

스크립트는 종료 시점에 `BACKUP_RETENTION_DAYS`(기본 7)보다 오래된 백업을 정리합니다. `--no-prune`으로 정리 생략 가능.

## Admin UI로 수동 백업

브라우저를 선호하는 운영자라면 `/admin/backup`이 셸로 떨어지지 않고도 같은 백업·복원 흐름을 노출합니다.

![갓 설치된 환경의 Admin 백업 페이지. 동작 버튼은 페이지 머리글에 있고, 첫 백업이 만들어지기 전까지 목록 자리에 빈 상태 안내가 나옵니다](/img/screenshots/admin-backup-list.png)

동작 버튼은 페이지 머리글에 있습니다. **새로 고침**, **Upload and restore…**, 그리고 오른쪽 끝의 주 버튼 **지금 수동 백업 실행** 순서입니다. 목록 표는 여섯 컬럼을 보여줍니다. `NAME`, `KIND`, `CREATED`, `SIZE`, `DB REVISION`, `ACTIONS`입니다. 갓 설치된 환경에서는 표 대신 빈 상태 안내(*"No backups yet"*)가 나옵니다. 수동 백업을 실행하거나 야간 자동 작업을 기다리면 됩니다.

### 백업 트리거

1. `/admin/backup`을 엽니다(Admin 사이드바 → **Backup**).
2. **지금 수동 백업 실행**을 클릭합니다. 버튼은 `super_admin` 전용입니다.
3. 포털이 Celery 태스크를 큐에 넣습니다 — 행이 즉시 표에 나타나며 상태 `running`과 실시간 진행 바가 표시됩니다.
4. 태스크 완료 시 행이 `succeeded`로 전환되고 타임스탬프 옆에 **다운로드** 링크가 표시됩니다.

![Admin 백업 — 수동 트리거 직후 표시되는 toast 알림](/img/screenshots/admin-backup-trigger-toast.png)

목록 표는 타임스탬프, 크기, `auto` 배지(Celery Beat가 만든 백업에 부여), `Download`, `Delete`를 보여줍니다. auto-tagged 백업은 자물쇠 아이콘으로 표시되며 — **7일 자동 보존** 정책의 대상이고 시간순으로 정리됩니다. 수동 백업은 자동 보존 대상이 아니며 `Delete`를 클릭해야만 삭제됩니다.

### Celery Beat로 스케줄

매일 **00:00 UTC**의 백업이 `apps/backend/tasks/backup.py`에 기본 스케줄되어 있으며 추가 구성이 필요 없습니다. v0.10.0에서 스케줄은 항상 켜져 있습니다 — 비활성화 env 토글이 없습니다(`BACKUP_DAILY_ENABLED` 스위치는 로드맵 항목). Celery Beat 대신 호스트 측 스케줄러를 선호한다면 자동 백업을 안전망으로 두고 아래 cron / systemd 레시피를 추가하세요 — 두 워크플로는 독립적입니다.

### UI에서 Upload + Restore

**Upload and restore…**는 이전에 다운로드한 `.tar.gz` 아카이브(`scripts/backup.sh`가 만든 번들)를 받습니다.

1. 페이지 머리글의 **Upload and restore…**를 클릭해 아카이브를 선택합니다(최대 **10 GB**. 더 큰 백업은 CLI 복원 경로를 사용합니다). 확인 대화상자가 열립니다.
2. 대화상자의 경고를 주의 깊게 읽으세요. 복원은 라이브 데이터베이스와 workspace를 덮어씁니다. 대화상자에는 선택한 파일 이름도 나옵니다.
3. 확인 필드에 **`restore`**(소문자, 정확히 일치)를 입력하세요. 입력이 일치할 때까지 빨간 **복원** 버튼은 비활성화 상태입니다.
4. **복원**을 클릭합니다. **취소**, 닫기 버튼, Escape 키 중 하나를 쓰면 아무것도 업로드하지 않고 대화상자가 닫힙니다.

![경고와 비활성 Restore 버튼이 표시된 복원 확인 대화상자(입력이 일치하면 활성화)](/img/screenshots/admin-backup-restore-modal.png)

타이핑 게이트가 일치하면 파괴적 **복원** 버튼이 활성화됩니다. 아래 스크린샷은 게이트가 풀리는 순간을 포착했습니다 — 입력된 `restore` 토큰, 표시된 경고 패널, 그리고 이제 클릭 가능해진 버튼:

![Admin 백업 — 타이핑 게이트 통과 후 활성화된 Restore 버튼](/img/screenshots/admin-backup-restore-typing-gate-enabled.png)

프론트엔드는 입력된 확인과 함께 명시적으로 `X-Confirm-Restore: yes` 헤더를 폼에 실어 제출하며, 백엔드는 복원 태스크를 큐에 넣기 전에 **헤더와 `super_admin` 역할 모두**를 검증합니다. 누락 또는 불일치 헤더는 **HTTP 412 (Precondition Failed)**와 `type=urn:trustedoss:problem:restore_confirmation_required`, `title="Restore confirmation header missing"`를 가진 problem document로 응답합니다. 412는 RFC 9110 §15.5.13에 부합 — 요청 자체는 well-formed 이며 누락된 것은 파괴적 복원의 사전조건(precondition)입니다. 이중 게이트는 의도된 설계입니다 — 복원은 파괴적이고 되돌릴 수 없습니다.

진행은 수동 백업과 같은 방식으로 스트리밍됩니다. 복원이 완료되면 행이 `succeeded`로 전환되며 라이브 애플리케이션이 즉시 복원된 상태를 반영합니다(사용자 테이블 자체가 교체되므로 기존 JWT는 무효화됩니다).

## 자동 백업 스케줄링

`cron`이 가장 단순한 경로입니다.

<!-- docs-uat: id=backup-cron-schedule kind=shell ctx=host tier=nightly waiver=host-cron-scheduler-config -->
```bash
sudo crontab -e
# Minute Hour DoM Month DoW Command
0 3 * * *  cd /opt/trustedoss-portal && bash scripts/backup.sh >> /var/log/trustedoss-backup.log 2>&1
```

호스트 로컬 시간 03:00에 매일 실행됩니다. 스택의 한가한 시간대로 시간을 조정하세요.

관리형 스케줄러(systemd 타이머)는 아래 [systemd 타이머 레시피](#systemd-타이머-레시피)를 보세요.

## Helm 설치의 백업 {#helm}

이 가이드의 스크립트는 `docker-compose`를 실행하므로 Kubernetes 설치에는 쓸 수
없습니다. Helm 설치에서는 매일 도는 Celery Beat 백업과 `/admin/backup` 페이지로
백업하고, 백업 파일을 저장할 볼륨은 차트가 만듭니다.

**백업이 저장되는 위치.** 차트는 `<release>-trustedoss-backups`라는 PVC를 만들어
`/opt/trustedoss/backups`(`backups.mountPath`)에 마운트하고, `BACKUPS_ROOT`를 이
경로로 설정합니다. 마운트하는 파드는 다음과 같습니다.

- 백엔드. 백업 목록 조회, 다운로드, 삭제를 처리하고, 복원용으로 업로드된
  아카이브를 이 볼륨에 둡니다.
- 백업과 복원 작업을 실행하는 보안 검사 작업자(`worker-security-check`)입니다.

이 파드들이 모두 같은 파일을 봐야 하므로, 노드가 여러 대인 클러스터에서는 스캔
workspace와 마찬가지로 PVC가 `ReadWriteMany`여야 합니다.
`backups.persistence.accessMode`와 `backups.persistence.storageClassName`을 따로
지정하지 않으면 `workspace.persistence`의 값을 그대로 쓰므로, 백업 볼륨은
workspace가 이미 쓰는 클래스에 만들어집니다. 실제로 적용되는 클래스가 클러스터
기본 클래스이고 접근 모드가 `ReadWriteMany`이면 설치 안내문(NOTES)에 경고가
나옵니다.

**업로드로 복원할 때.** ingress-nginx에서는 복원 경로에 별도 상한(10 GiB,
[업로드 크기 상한](../installation/helm.md#upload-limits) 참고)이 있고, 업로드를
백엔드로 바로 전달합니다. 백엔드는 파일을 임시 디렉터리에 쓴 다음 백업 볼륨으로
복사하므로 노드에 아카이브 크기만큼 여유 공간이 필요합니다. 로드 밸런서에 설정된
시간 제한보다 오래 걸리는 업로드는 거기에서 끊깁니다.

**백업 볼륨이 없던 차트에서 업그레이드할 때.** 업그레이드하면 PVC가 새로 생기고,
백엔드와 워커 파드는 이 PVC가 바인딩될 때까지 시작하지 않습니다. 접근 모드와
클래스를 workspace에서 가져오므로, workspace가 바인딩되어 있는 설치라면 백업 PVC도
같은 클래스에 만들어집니다. 업그레이드 전에 다음을 확인합니다. workspace가
`existingClaim`을 쓰면 차트가 그 PVC의 클래스를 알 수 없으므로
`backups.persistence.storageClassName`을 직접 지정합니다. 그 클래스가
`backups.persistence.size` 크기의 볼륨을 하나 더 만들 수 있는지 확인합니다. 직접
만든 저장소를 쓰려면 `backups.persistence.existingClaim`에 지정합니다.

**용량 산정.** 백업 하나에는 압축한 데이터베이스 덤프와 스캔 workspace의 tar가
들어 있어서, 크기가 데이터베이스보다 workspace 크기를 따라갑니다. 매일 만드는
`auto-` 백업은 7개까지 보관하고, 수동 백업은 직접 지울 때까지 남습니다. 대략
(덤프 + workspace) x 8로 잡고 `backups.persistence.size`(기본값 `50Gi`)를
설정합니다.

```yaml
backups:
  persistence:
    storageClassName: nfs-rwx   # 클러스터의 RWX 클래스
    size: 200Gi
    # 미리 만든 PVC를 쓰려면:
    # existingClaim: trustedoss-backups
```

**클러스터 밖으로 백업 복사.** `/admin/backup`에서 백업을 내려받거나, 워커 파드에서
디렉터리를 복사합니다.

<!-- docs-uat: id=backup-helm-copy-off-cluster kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
POD=$(kubectl -n trustedoss get pod -l app.kubernetes.io/component=worker-security-check \
  -o jsonpath='{.items[0].metadata.name}')
kubectl -n trustedoss exec "$POD" -- ls -l /opt/trustedoss/backups
kubectl -n trustedoss cp "$POD:/opt/trustedoss/backups/auto-20260509T000000Z" \
  ./auto-20260509T000000Z
```

**복원.** `/admin/backup`의 **Upload and restore**를 사용합니다(아카이브 최대
10 GB). 업로드한 아카이브는 같은 PVC에 놓인 뒤 워커가 복원합니다.

**삭제.** 차트는 PVC에 `helm.sh/resource-policy: keep` 어노테이션을 붙이므로
`helm uninstall`을 실행해도 백업은 남습니다. 더 이상 필요 없으면 PVC를 직접
삭제하거나 `backups.persistence.keepOnUninstall: false`로 설정합니다.

## 호스트 외부 저장

로컬 백업은 데이터베이스 손상을 보호하지만 호스트 손실은 보호하지 않습니다. 보존 정책의 일부로 백업을 호스트 외부로 이동하세요.

<!-- docs-uat: id=backup-offhost-s3 kind=shell ctx=host tier=nightly waiver=external-s3-credentials -->
```bash
# 예: AWS S3 야간 동기화(backup.sh 실행 후)
aws s3 sync /opt/trustedoss-portal/backups/ \
  s3://acme-trustedoss-backups/ \
  --exclude "*" --include "*.sql.gz" --include "*.tar.gz" --include "manifest.json" \
  --storage-class STANDARD_IA
```

다른 대상도 동일: `rclone copy`(Backblaze B2, Wasabi, GCS), `rsync`(NFS / SSH), 기존 백업 에이전트.

## 백업에서 복원

<!-- docs-uat: id=restore-cli kind=shell ctx=host tier=nightly waiver=interactive-hardcoded-dir-roundtrip-covered-by-install-uat -->
```bash
bash scripts/restore.sh backups/2026-05-09-030000
```

확인 프롬프트:

```text
About to restore from backups/2026-05-09-030000
! This will:
!   - REPLACE the current database content
!   - REPLACE /opt/trustedoss/workspace (if workspace.tar.gz present)
Continue? [y/N]
```

**`y`** 입력으로 진행.

스크립트 동작:

1. `backend`, `frontend`, `worker-scan`, `worker-default`, `worker-security-check`, `beat`(와 `worker-engine`) 중지. Postgres + Redis 유지.
2. `postgres.sql.gz`를 라이브 데이터베이스로 복원(`pg_dump --clean`이 객체 drop 선행).
3. `workspace.tar.gz`를 `WORKSPACE_HOST_PATH`로 복원하고(기존 파일은 먼저 제거), `security-checks.tar.gz`를 보안 검사 볼륨으로 복원합니다. 백업 시점에 처리를 기다리던 업로드는 원본이 없으므로 해당 실행은 실패로 끝나고 CI 작업이 다시 업로드해야 합니다. 이 파일이 없는 백업을 복원하면 볼륨은 그대로 둡니다.
4. 애플리케이션 컨테이너 재시작.
5. 라이브 Alembic head가 `manifest.json`과 일치하는지 검증, 불일치 시 경고.

성공 시 출력:

```text
✓ database restored
✓ workspace restored
✓ application restarted
✓ alembic head matches manifest (9f1c8d2a3b4e)

Restore complete
```

## 재해 복구 런북

호스트 전체가 손실되면:

1. **동일 OS·커널·Docker 버전의 대체 호스트 프로비저닝**.
2. `bash scripts/install.sh`로 **포털 설치**. 가능하면 동일 공개 URL 사용(DNS 재포인팅).
3. 상태를 깔끔히 교체하기 위해 **스택 중지**:

   ```bash
   docker-compose -f docker-compose.yml stop backend frontend worker-scan worker-default worker-security-check beat
   ```

4. 호스트 외부 저장소에서 **백업 복사**:

   ```bash
   aws s3 cp s3://acme-trustedoss-backups/backups/2026-05-09-030000 \
     /opt/trustedoss-portal/backups/2026-05-09-030000 --recursive
   ```

5. **복원**:

   ```bash
   bash scripts/restore.sh backups/2026-05-09-030000
   ```

6. 원래 super-admin으로 **로그인**. 프로젝트·스캔·감사 로그 검증.

5단계(복원 자체)만 직접 측정한 값이 있습니다 — 위 [복구 목표(RPO/RTO)](#recovery-objectives)를 참고하세요(데모 규모 기준 약 35초, 데이터베이스 크기가 커지면 비례해서 늘어남). 1~2단계(대체 호스트 프로비저닝, 포털 설치)와 4단계의 다운로드는 각 운영자의 인프라와 네트워크에 달려 있어 이 저장소가 근거를 가지고 수치를 매길 수 있는 부분이 아닙니다 — 고정된 합산치 대신 실제 프로비저닝·전송 시간에 맞춰 예산을 잡으세요.

## Forward-only 마이그레이션과 복원 {#forward-only-migrations-and-restore}

포털은 `alembic downgrade`를 지원하지 않습니다. **이전** 백업이 직접 소비할 수 없는 상태로 마이그레이션이 스키마를 둔 새 릴리스로 업그레이드한 경우, 복원 스크립트의 manifest 체크가 경고합니다.

```text
! alembic head mismatch. expected=9f1c8d2a3b4e current=ab12cd34ef56
! Run: docker-compose -f docker-compose.yml exec backend alembic upgrade head
```

해결: 복원된 데이터베이스는 **이전** head이고 현재 컨테이너 코드는 **새** head입니다. 두 옵션:

1. **코드를 롤백** — `.env`의 `IMAGE_TAG`를 백업을 만든 버전으로 변경 후 `docker-compose -f docker-compose.yml up -d`. 스키마와 코드가 일치합니다.
2. **Forward 마이그레이션 재적용** — 복원된 데이터베이스에서 `alembic upgrade head`. Forward-only 데이터 마이그레이션은 멱등이라 깔끔히 재실행되어야 합니다. **스테이징에서 먼저 테스트하세요.**

사고 복구 시 옵션 (1) 권장, 의도된 계획 단계에서만 옵션 (2) 권장.

## 암호화된 백업

덤프는 평문 SQL입니다. 저장 시 암호화:

<!-- docs-uat: id=backup-encrypt-gpg kind=shell ctx=host tier=nightly waiver=encrypt-at-rest-variant-needs-gpg-and-shred -->
```bash
bash scripts/backup.sh
gpg --symmetric --cipher-algo AES256 \
  backups/2026-05-09-030000/postgres.sql.gz
gpg --symmetric --cipher-algo AES256 \
  backups/2026-05-09-030000/workspace.tar.gz
shred -u backups/2026-05-09-030000/{postgres.sql.gz,workspace.tar.gz}
```

복원 시 `gpg --decrypt`를 먼저, 그 다음 표준 복원 흐름. 분기별로 복호화 경로를 테스트하세요.

## systemd 타이머 레시피 {#systemd-타이머-레시피}

cron 대신 systemd 타이머를 선호한다면:

```ini
# /etc/systemd/system/trustedoss-backup.service
[Unit]
Description=BomLens Portal nightly backup

[Service]
Type=oneshot
WorkingDirectory=/opt/trustedoss-portal
ExecStart=/usr/bin/env bash scripts/backup.sh
StandardOutput=journal
StandardError=journal

# /etc/systemd/system/trustedoss-backup.timer
[Unit]
Description=BomLens Portal nightly backup timer

[Timer]
OnCalendar=*-*-* 03:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

활성화:

<!-- docs-uat: id=backup-systemd-enable kind=shell ctx=host tier=nightly waiver=host-systemd-timer -->
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now trustedoss-backup.timer
```

## 정상 동작 확인

백업 후:

<!-- docs-uat: id=backup-verify-dir kind=manual tier=manual -->
1. `backups/` 아래 새 디렉터리에 예상한 세 파일이 존재.
<!-- docs-uat: id=backup-verify-manifest kind=manual tier=manual -->
2. `manifest.json`이 JSON으로 디코드되며 비어 있지 않은 `alembic_head`를 포함.
<!-- docs-uat: id=backup-verify-gzip kind=manual tier=manual -->
3. `gunzip -t backups/.../postgres.sql.gz` 성공(gzip 무결성 체크).

복원 후:

<!-- docs-uat: id=restore-verify-signin kind=manual tier=manual -->
1. 백업 시점의 자격증명으로 포털에 깔끔히 로그인.
<!-- docs-uat: id=restore-verify-counts kind=manual tier=manual -->
2. 프로젝트 수·스캔 수·감사 로그 행 수가 예상과 일치.
<!-- docs-uat: id=restore-verify-health kind=manual tier=manual -->
3. **/admin/health**가 모두 녹색.

## 트러블슈팅

:::info 먼저 확인할 로그
- `docker-compose logs --tail=500 beat | grep daily-auto-backup` — beat 스케줄러가 예정대로 태스크를 발사했는가?
- `docker-compose logs --tail=2000 worker-security-check | grep "backup\."`: 태스크 결과(completed / failed / pruned / restored).
- `/admin/backup/list` API — 가장 최근 시도 + 상태.
:::

### `pg_dump`가 권한 거부 오류

스크립트는 postgres 컨테이너 안에서 `pg_dump`를 실행합니다 — 호스트 권한 문제는 없어야 합니다. `.env`의 `POSTGRES_USER`가 라이브 사용자와 일치하는지 확인:

<!-- docs-uat: id=backup-troubleshoot-roles kind=shell ctx=host tier=nightly waiver=production-compose-diagnostic -->
```bash
docker-compose -f docker-compose.yml exec postgres \
  psql -U postgres -c '\du'
```

### Workspace 단계에서 복원 중단

스크립트는 tar 추출 전에 `rm -rf "$WORKSPACE_HOST_PATH"`를 실행합니다. 디렉터리가 read-only 마운트이거나 다른 프로세스가 사용 중이면 rm이 실패합니다. 마운트를 풀고 재실행하세요.

### "alembic head mismatch" 경고

[Forward-only 마이그레이션과 복원](#forward-only-마이그레이션과-복원) 참고.

### 백업 스크립트가 빈 workspace tar로 조용히 성공

`tar`는 archive 동안 변경되는 파일을 건너뜁니다. workspace가 활발히 변하면 백업 전 워커를 중지하세요.

<!-- docs-uat: id=backup-troubleshoot-stop-worker kind=shell ctx=host tier=nightly waiver=production-compose-worker-pause -->
```bash
docker-compose -f docker-compose.yml stop worker-security-check
bash scripts/backup.sh
docker-compose -f docker-compose.yml start worker-security-check
```

이는 30초 스캔-일시 정지 윈도와 일관성 보장된 workspace tar를 교환합니다.

## 로드맵

다음 기능들은 초기 문서에 언급되었으나 v0.10.0 에는 **반영되지 않았습니다**.

- `BACKUP_DAILY_ENABLED=false` env 토글로 Celery Beat 일일 스케줄을 옵트아웃(현재는 스케줄이 항상 켜져 있음 — 호스트 스케줄러를 추가로 사용하되 대체로는 사용하지 마세요).

## 함께 보기

- [설치](../installation/docker-compose.md)
- [업그레이드](../installation/upgrade.md)
- [디스크·시스템 health](./disk-and-health.md)
- [하드닝](./hardening.md) - 백업 암호화는 더 긴 프로덕션 체크리스트의 한 항목일 뿐입니다.
- [Postgres 크기 산정과 커넥션 튜닝](./postgres-tuning.md)
