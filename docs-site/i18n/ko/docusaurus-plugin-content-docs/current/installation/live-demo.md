---
id: live-demo
title: 읽기 전용 데모
description: 브라우저에서 정적 데모로 BomLens Portal을 둘러보거나, 매일 밤 데이터셋을 초기화하는 읽기 전용 데모 인스턴스를 직접 운영합니다.
sidebar_label: 데모
sidebar_position: 4
---

# 읽기 전용 데모

BomLens Portal을 실제로 쓰려고 설치하기 전에 살펴보는 방법은 두 가지입니다. 브라우저에서 여는
**정적 데모**와, 직접 운영하는 **읽기 전용 인스턴스**입니다.

## 정적 데모 둘러보기 {#try-the-static-demo}

정적 데모는
**[bomlens.github.io/bomlens-portal/demo/](https://bomlens.github.io/bomlens-portal/demo/)**에
있습니다. 릴리스를 만들 때 캡처한 API 응답으로 동작하는 웹 앱 빌드라서, 브라우저
안에서만 동작하고 서버로는 아무것도 보내지 않습니다.

- **역할 선택**: 로그인 화면에서 역할을 고릅니다. **Continue as administrator**는
  모든 프로젝트와 관리자 화면을 보고, **Continue as developer**는 한 팀의 프로젝트를
  봅니다. 계정이나 비밀번호는 필요 없고, 상단 배너에서 두 역할을 바꿀 수 있습니다.
- **둘러보기**: 프로젝트, 컴포넌트, 취약점, 라이선스, 의무사항, SBOM, 스캔, 승인을
  볼 수 있습니다. 데이터는 시드된 데모 데이터셋과 오픈소스 프로젝트 세 개의 스캔
  결과입니다. 필터, 정렬, 페이지 이동이 동작합니다. SBOM, NOTICE, Excel 보고서
  내려받기와 완료된 스캔의 로그도 들어 있습니다.
- **DevSecOps**: 프로젝트마다 있는 DevSecOps 탭, 전사 **DevSecOps 현황** 화면과
  ISO/IEC 18974 증적 화면에는 실제 도구 출력으로 만든 보안 검사 실행 기록이
  나옵니다(시크릿 탐지, SAST, SCA, 컨테이너, IaC, DAST 스캐너). 시드된 프로젝트는
  검사 매트릭스에 모든 상태가 나오도록 구성했습니다. 최근에 실행된 검사, 오래된
  검사, 실패한 실행, 실행된 적 없는 검사, 사유와 함께 해당 없음으로 선언한 검사가
  있고, 성숙도는 1단계부터 3단계까지입니다.
- **할 수 없는 것**: 데이터를 바꾸는 작업은 모두 할 수 없습니다. 생성, 수정, 삭제,
  승인, 스캔 시작, SBOM 업로드는 비활성화되어 있거나 읽기 전용 데모 안내가
  나옵니다. 텍스트 검색, PDF 보고서, CSV 내보내기, 스캔 실시간 진행 표시도 없고,
  읽기 전용 인스턴스가 숨기는 관리자 화면(백업, 익명화 대기열 등)도 없습니다.
- **데이터 시점**: 릴리스마다 데모를 새로 게시하므로 화면은 최신 릴리스의
  화면입니다. 시스템 안에서 일어난 일의 시각(스캔, 감사 항목, 알림)은 캡처한 뒤
  지난 시간만큼 앞으로 옮겨 최근 일처럼 보입니다. CVE 공개일 같은 외부 날짜는
  캡처한 값 그대로입니다.

자기 코드를 스캔하려면 [BomLens Portal을 설치](docker-compose.md)하거나
[Quickstart](../quickstart.md)를 따라 하세요.

## 읽기 전용 데모 직접 운영하기 {#run-your-own-read-only-demo}

이 문서의 나머지는 다른 사람이 로그인할 수 있는 읽기 전용 인스턴스를 운영하는 방법을
설명합니다. 누구나 실제 프로젝트, 스캔, 취약점, 라이선스, SBOM, 보고서를 둘러볼 수
있지만, **모든 쓰기 작업은 비활성화**되며 데이터셋은 매일 밤 깨끗한 상태로
초기화됩니다.

데모 데이터셋으로 시드한 인스턴스에는 시드된 데모 계정이 있습니다.
`explore@demo.trustedoss.dev`(Super admin), `dev@demo.trustedoss.dev`(Developer),
팀별 `*-admin@demo.trustedoss.dev` 계정이며, 비밀번호는 모두
`DEMO_SUPER_ADMIN_PASSWORD` 값입니다(아래 **데모 비밀번호 고정** 참고). 로그인
화면에는 `explore@demo.trustedoss.dev`의 자격 증명을 채우는 버튼이 있습니다. 이
버튼은 공개된 기본 비밀번호를 채우므로, 비밀번호를 직접 정했다면 그 값을 방문자에게
따로 알려 주세요. 회원가입은 제공하지 않습니다. 계정을 만드는 것도 쓰기 작업이기
때문입니다.

두 가지 독립적인 구성 요소로 이루어집니다.

1. **`DEMO_READ_ONLY` 읽기 전용 모드** (모든 배포).
2. **일일 자동 리셋** (데모 호스트의 systemd 타이머가 리셋 스크립트를 백엔드
   컨테이너 안에서 실행).

## 1. 읽기 전용 모드 (`DEMO_READ_ONLY`)

백엔드 환경 변수를 설정합니다.

```bash
DEMO_READ_ONLY=true
```

(허용되는 truthy 값은 `1`, `true`, `yes`, `on`이며 대소문자를 구분하지 않습니다. 요청 시점에
읽으므로, 값을 바꿀 때 재빌드 없이 프로세스 재시작만 하면 됩니다.)

활성화되면 단일 미들웨어가 **API 전체**에 정책을 강제하므로, 개별 엔드포인트가
정책을 우회할 수 없습니다.

- **읽기는 항상 통과**: `GET`, `HEAD`, `OPTIONS`(마지막은 CORS preflight 유지용).
- **쓰기는 기본 차단**: 모든 `POST`, `PUT`, `PATCH`, `DELETE`(및 기타 메서드)는
  **허용 목록(allow-list)**에 없으면 거부됩니다.
- 허용 목록은 데모에 꼭 필요한 인증 흐름뿐입니다: `POST /auth/login`,
  `POST /auth/refresh`, `POST /auth/logout`. 그 외 회원가입, 비밀번호 재설정·
  변경, 프로젝트 생성, 스캔 트리거, 승인, 설정, 웹훅, 파일 업로드는 모두
  차단됩니다.

차단된 요청은 `Content-Type: application/problem+json`의 **RFC 7807** `403`을
받습니다.

```json
{
  "type": "urn:trustedoss:problem:demo-read-only",
  "title": "Read-only demo",
  "status": 403,
  "detail": "This is a read-only live demo. Creating, updating, or deleting data is disabled. …",
  "instance": "/v1/projects",
  "demo_read_only": true
}
```

### 관리자 화면

공개된 데모 계정 중에는 Super admin이 있어 방문자가 관리자 화면을 열 수 있습니다.
그래서 이 화면들은 읽기도 좁혀 둡니다.

- `/v1/admin`과 `/v1/user-anonymisation` 아래 요청은 보여 줘도 되는 화면의 `GET`만
  통과합니다. 시스템 상태와 피드 패널(Trivy DB, KEV, 지원 종료, 악성 패키지), 디스크
  사용량, 스캔 큐, 팀, 조직, 사용자, 감사 로그가 여기에 해당합니다.
- 그 밖의 요청은 같은 `403` 문제 유형에 `"demo_admin_hidden": true`를 붙여
  거부합니다. 백업, 사용자·감사 로그 CSV 내보내기, 레지스트리·티켓 자격 증명,
  API 키 해시 마이그레이션, 익명화 대기열이 여기에 속합니다. 새 관리자
  엔드포인트는 목록에 추가하기 전까지 거부됩니다.
- 사용자 화면과 감사 로그 화면에는 `demo-org` 조직만 나옵니다. 이 조직의 팀에
  멤버십이 있는 사용자, 그리고 그런 사용자가 행위자이거나 이 조직의 팀에 속한
  감사 항목입니다. 호스트 운영자 계정처럼 데모 밖의 계정은 보이지 않고, 그런
  계정이 데모 팀에 남긴 감사 항목에는 행위자가 표시되지 않습니다.
- 팀, 조직, 스캔 큐, 그룹 디렉터리, 프로젝트, 대시보드도 `demo-org` 조직으로
  한정됩니다. 이 조직 밖의 팀이나 프로젝트는 조회할 수 없습니다.
- 보고서와 SBOM을 내려받아도 보고서 다운로드 이력에 행이 추가되지 않습니다.
  개인 데이터 내보내기(`GET /v1/users/me/export`)도 거부합니다. 데모 계정은
  여러 방문자가 함께 쓰므로 다른 방문자의 로그인 기록까지 담기기 때문입니다.

### 우회 방지

이 가드는 **차단 목록이 아니라 허용 목록**입니다. 나중에 추가되는 변이
엔드포인트는 별도 수정 없이 자동으로 차단됩니다. 허용 목록 비교 전에 경로를
정규화(역슬래시 변환, `.`/`..` 세그먼트 해석, 끝 슬래시 제거)하므로
`/v1/projects/../auth/login` 같은 트래버설로 쓰기 경로를 허용 목록에 끼워 넣을 수
없습니다. HTTP 메서드는 대소문자 무관으로 비교하고 허용 목록은 `(메서드, 경로)`
쌍을 키로 쓰므로, 비정상 메서드가 허용된 경로에 편승할 수 없습니다.

### 프론트엔드 동작

SPA는 공개 `GET /health` 응답(`{"status":"ok","demo_read_only":true}`)에서
플래그를 읽어,

- 앱 상단에 슬림한 **"읽기 전용 데모"** 배너를 표시하고,
- 쓰기 액션(예: "스캔", "프로젝트 등록" 버튼)을 비활성화하고 이유를 툴팁으로
  안내합니다.

실제 경계는 미들웨어이며, UI 게이팅은 막다른 클릭을 줄이는 보조 수단입니다.

## 2. 일일 자동 리셋 (systemd 타이머)

데모 호스트에서는 리셋을 **systemd 타이머**로 실행합니다. 유닛 파일은
`deploy/systemd/`에 있습니다.

- `trustedoss-demo-reset.service`: 리셋 스크립트를 실행 중인 백엔드 컨테이너
  안에서 실행하는 `oneshot` 유닛입니다.

  ```
  ExecStart=/usr/local/bin/docker-compose -f docker-compose.yml \
    exec -T -e APP_ENV=demo backend python -m scripts.reset_demo
  ```

  컨테이너 안에서 실행하면 HTTP `DEMO_READ_ONLY` 가드를 우회합니다(스크립트가
  Postgres에 직접 접근). 스크립트 자체의 `APP_ENV` 허용 목록이 안전 경계입니다.
- `trustedoss-demo-reset.timer`: 서비스를 매일 **03:17 UTC**에 실행합니다
  (`OnCalendar=*-*-* 03:17:00 UTC`, `Persistent=true` 이므로 호스트가 내려가 있어
  놓친 리셋은 다음 부팅 때 한 번 실행됩니다).

리셋(`apps/backend/scripts/reset_demo.py`)은,

- **데모 데이터셋만 삭제**: `demo-org` 조직(FK cascade로 팀 → 프로젝트 → 스캔 →
  finding 제거)과 데모 사용자(**demo-org 멤버십 기준**: demo-org 에만 속한
  사용자만 삭제; cascade로 멤버십·알림 제거). 전체 truncate가 아니므로 다른
  조직에도 속한 다른 테넌트의 데이터는 절대 건드리지 않습니다.
- 멱등한 `seed_demo._seed`로 **재시드** 하므로 데이터셋 형태가 일반 시드와 단일
  소스로 일치합니다. 시드는 데모 프로젝트의 보안 검사 실행 기록도 만들고, 실행 시각은
  초기화 시점에서 거꾸로 계산합니다. 이를 위해 쓰기 가능한
  `SECURITY_CHECK_STORAGE_PATH`가 필요합니다(Compose 파일이 마운트합니다). 없으면
  시드는 실행 기록을 건너뛰고 출력에 그 사실을 남깁니다.
- `APP_ENV`가 `dev` 또는 `demo`가 아니면 **실행을 거부**합니다(프로덕션
  데이터베이스에는 절대 실행되지 않음).

호스트에서 타이머를 설치하고 활성화합니다.

```bash
sudo cp deploy/systemd/trustedoss-demo-reset.service /etc/systemd/system/
sudo cp deploy/systemd/trustedoss-demo-reset.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now trustedoss-demo-reset.timer
```

:::note 데모 비밀번호 고정
호스트 `.env`에 `DEMO_SUPER_ADMIN_PASSWORD`를 설정하세요. 설정하지 않으면 무작위
비밀번호가 생기는 것이 **아닙니다**. 시드가 고정값으로 넘어가는데, 그 값은 이 저장소와
문서에 공개되어 있습니다. 그대로 두면 인스턴스의 모든 계정이
누구나 찾아볼 수 있는 비밀번호를 쓰게 됩니다. 직접 값을 정하고, 데모는 그 네트워크에
닿을 수 있는 사람 누구에게나 열려 있다고 보세요.
:::

:::note 수동 리셋
타이머를 기다리지 않고 즉시 리셋을 실행합니다.

```bash
sudo systemctl start trustedoss-demo-reset.service
# 또는 내부 명령을 직접 실행:
docker-compose -f docker-compose.yml exec -T -e APP_ENV=demo backend python -m scripts.reset_demo
```
:::

## 로컬 읽기 전용 데모 (Docker Compose)

읽기 전용 모드는 모든 배포에서 동작합니다. 로컬 읽기 전용 인스턴스는 `.env`에
`DEMO_READ_ONLY=true`를 추가하고 백엔드를 다시 만들면(`docker-compose up -d backend`) 됩니다. systemd 타이머는
데모 호스트용이며, 로컬에서는 깨끗한 데이터셋이 필요할 때마다 백엔드 컨테이너
안에서 리셋을 다시 실행하세요.

```bash
docker-compose -f docker-compose.dev.yml exec -e APP_ENV=demo backend \
  python -m scripts.reset_demo
```
