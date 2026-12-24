from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, Index, text)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


# ---------------------------------------------------------------- 사용자/권한
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    display_name: Mapped[str] = mapped_column(String(128), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # master | admin | viewer
    can_shell: Mapped[bool] = mapped_column(Boolean, default=False)
    group_scope: Mapped[list] = mapped_column(JSON, default=list)  # 접근 가능한 서버 그룹 id (빈 값 = 전체)
    totp_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    theme: Mapped[str] = mapped_column(String(16), default="classic", server_default=text("'classic'"))  # classic | white | dark
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(16), default="approved", server_default=text("'approved'"))  # approved | pending/rejected(없어진 회원가입 기능으로 남은 미승인 계정)
    signup_info: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # 예전 가입 신청 내용 (기존 DB 호환용)
    active_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # 승인·재활성화 시각 (장기 미접속 기준)
    disabled_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)  # dormant = 장기 미접속 자동 비활성화
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    token_version: Mapped[int] = mapped_column(Integer, default=0)
    last_login: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------- 설정 (모두 DB, 웹 UI 에서 편집)
class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict | list | str | int | bool | None] = mapped_column(JSON)
    updated_by: Mapped[str] = mapped_column(String(64), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class SystemSecret(Base):
    """첫 기동 시 자동 생성되는 비밀값 (JWT 서명키, 자격증명 암호화키). 사용자가 다루지 않음."""
    __tablename__ = "system_secrets"
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


# ---------------------------------------------------------------- 대상 서버
class TargetGroup(Base):
    __tablename__ = "target_groups"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")


class Credential(Base):
    """에이전트리스(SSH/WinRM) 접속 자격증명. secret 은 암호화 저장."""
    __tablename__ = "credentials"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    kind: Mapped[str] = mapped_column(String(16))  # ssh_password | ssh_key | winrm (네트워크 장비는 ssh_* 를 Telnet 에도 사용)
    username: Mapped[str] = mapped_column(String(128))
    secret_enc: Mapped[str] = mapped_column(Text)  # 비밀번호 또는 개인키
    become: Mapped[str] = mapped_column(String(16), default="none")  # none | sudo | su | enable(네트워크 장비 특권 모드)
    become_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Target(Base):
    __tablename__ = "targets"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    hostname: Mapped[str] = mapped_column(String(255), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    connection: Mapped[str] = mapped_column(String(16), default="agent")  # agent | ssh | winrm | network
    platform: Mapped[str] = mapped_column(String(16), default="unix")  # unix | windows | network
    os_family: Mapped[str] = mapped_column(String(32), default="")  # linux | aix | solaris | windows | cisco_ios | juniper_junos ...
    net_proto: Mapped[str] = mapped_column(String(8), default="ssh", server_default="ssh")  # 네트워크 장비 접속: ssh | telnet(평문, 명시 허용 시만)
    os_name: Mapped[str] = mapped_column(String(128), default="")
    os_version: Mapped[str] = mapped_column(String(128), default="")
    arch: Mapped[str] = mapped_column(String(32), default="")
    group_id: Mapped[int | None] = mapped_column(ForeignKey("target_groups.id", ondelete="SET NULL"), nullable=True)
    credential_id: Mapped[int | None] = mapped_column(ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True)
    ssh_host_key: Mapped[str | None] = mapped_column(Text, nullable=True)  # TOFU 고정
    # 에이전트
    agent_uid: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)
    agent_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)  # 에이전트 공유키 (암호화 저장, 명령 서명용)
    agent_modules: Mapped[dict] = mapped_column(JSON, default=dict)  # 모듈 활성 여부 (매니저 지정)
    agent_reported_modules: Mapped[list] = mapped_column(JSON, default=list)
    agent_version: Mapped[str] = mapped_column(String(32), default="")
    approved: Mapped[bool] = mapped_column(Boolean, default=False)
    shell_allowed: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(16), default="offline")  # online | offline | pending
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    tags: Mapped[list] = mapped_column(JSON, default=list)
    description: Mapped[str] = mapped_column(Text, default="")
    manager_name: Mapped[str] = mapped_column(String(128), default="", server_default="")  # 관리자 (운영 담당자)
    owner_name: Mapped[str] = mapped_column(String(128), default="", server_default="")  # 관리책임자
    os_manual: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))  # OS 정보 수동 지정 (자동 감지로 덮어쓰지 않음)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    group: Mapped[TargetGroup | None] = relationship(lazy="joined")


class EnrollmentToken(Base):
    __tablename__ = "enrollment_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True)
    note: Mapped[str] = mapped_column(String(255), default="")
    group_id: Mapped[int | None] = mapped_column(ForeignKey("target_groups.id", ondelete="SET NULL"), nullable=True)
    auto_approve: Mapped[bool] = mapped_column(Boolean, default=False)
    max_uses: Mapped[int] = mapped_column(Integer, default=1)
    used: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------- 점검 팩 / 항목
class CheckPack(Base):
    """점검 스크립트 세트: 공통부(prelude) + 어댑터 + 항목 본문들 + (배치) 서브루틴."""
    __tablename__ = "check_packs"
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(Text, default="")
    platform: Mapped[str] = mapped_column(String(16))  # unix | windows
    shell: Mapped[str] = mapped_column(String(16))  # sh | cmd | powershell
    encoding: Mapped[str] = mapped_column(String(16), default="utf8")  # utf8 | ansi
    os_match: Mapped[str] = mapped_column(String(255), default="")  # 비우면 platform 전체, 정규식은 "os_family os_name os_version"
    timeout: Mapped[int] = mapped_column(Integer, default=1800)
    prelude: Mapped[str] = mapped_column(Text, default="")
    adapter: Mapped[str] = mapped_column(Text, default="")
    subroutines: Mapped[str] = mapped_column(Text, default="")
    variables: Mapped[dict] = mapped_column(JSON, default=dict)  # [환경 설정] 값 재정의
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    revision: Mapped[int] = mapped_column(Integer, default=1)
    updated_by: Mapped[str] = mapped_column(String(64), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    items: Mapped[list[CheckItem]] = relationship(back_populates="pack", order_by="CheckItem.seq",
                                                  cascade="all, delete-orphan")


class CheckItem(Base):
    __tablename__ = "check_items"
    id: Mapped[int] = mapped_column(primary_key=True)
    pack_id: Mapped[int] = mapped_column(ForeignKey("check_packs.id", ondelete="CASCADE"))
    seq: Mapped[int] = mapped_column(Integer)  # 실행 순서
    kind: Mapped[str] = mapped_column(String(16), default="check")  # check | shared(공통 수집 블록)
    code: Mapped[str] = mapped_column(String(32), default="")
    title: Mapped[str] = mapped_column(String(255), default="")
    category: Mapped[str] = mapped_column(String(64), default="")
    severity: Mapped[str] = mapped_column(String(8), default="중")  # 상 | 중 | 하
    note: Mapped[str] = mapped_column(String(255), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    body: Mapped[str] = mapped_column(Text, default="")
    judge_type: Mapped[str] = mapped_column(String(32), default="script")
    judge_expr: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    revision: Mapped[int] = mapped_column(Integer, default=1)
    updated_by: Mapped[str] = mapped_column(String(64), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    pack: Mapped[CheckPack] = relationship(back_populates="items")


class Revision(Base):
    """팩/항목 변경 이력 (스냅샷)."""
    __tablename__ = "revisions"
    id: Mapped[int] = mapped_column(primary_key=True)
    entity: Mapped[str] = mapped_column(String(16))  # pack | item
    entity_id: Mapped[int] = mapped_column(Integer)
    revision: Mapped[int] = mapped_column(Integer)
    snapshot: Mapped[dict] = mapped_column(JSON)
    changed_by: Mapped[str] = mapped_column(String(64))
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Profile(Base):
    """점검 프로필: 실행할 팩/항목 묶음."""
    __tablename__ = "profiles"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    pack_ids: Mapped[list] = mapped_column(JSON, default=list)
    excluded_item_ids: Mapped[list] = mapped_column(JSON, default=list)


# ---------------------------------------------------------------- 점검 작업 / 결과
class ScanJob(Base):
    __tablename__ = "scan_jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("profiles.id", ondelete="SET NULL"), nullable=True)
    pack_ids: Mapped[list] = mapped_column(JSON, default=list)
    target_ids: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued running done failed canceled
    progress: Mapped[dict] = mapped_column(JSON, default=dict)
    requested_by: Mapped[str] = mapped_column(String(64))
    schedule_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ScanRun(Base):
    """작업 × 대상 × 팩 단위 실행 기록 (원문 출력 보관)."""
    __tablename__ = "scan_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    pack_id: Mapped[int] = mapped_column(ForeignKey("check_packs.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str] = mapped_column(Text, default="")
    stdout: Mapped[str] = mapped_column(Text, default="")
    stderr: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ScanResult(Base):
    __tablename__ = "scan_results"
    __table_args__ = (Index("ix_result_target_item", "target_id", "item_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("scan_runs.id", ondelete="CASCADE"))
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"))
    item_id: Mapped[int | None] = mapped_column(ForeignKey("check_items.id", ondelete="SET NULL"), nullable=True)
    pack_key: Mapped[str] = mapped_column(String(64))
    code: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(8))
    status: Mapped[str] = mapped_column(String(16))  # PASS FAIL MANUAL NA ERROR
    detail: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    override_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # 담당자 수동 판정
    override_note: Mapped[str] = mapped_column(Text, default="")
    override_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Schedule(Base):
    __tablename__ = "schedules"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    cron: Mapped[str] = mapped_column(String(64))  # 분 시 일 월 요일
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("profiles.id", ondelete="CASCADE"), nullable=True)
    target_group_ids: Mapped[list] = mapped_column(JSON, default=list)  # 빈 값 = 전체
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(64))


# ---------------------------------------------------------------- 웹 쉘 / 감사
class ShellSession(Base):
    __tablename__ = "shell_sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    username: Mapped[str] = mapped_column(String(64))
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"))
    target_name: Mapped[str] = mapped_column(String(128))
    client_ip: Mapped[str] = mapped_column(String(64), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    blocked_count: Mapped[int] = mapped_column(Integer, default=0)


class ShellEvent(Base):
    __tablename__ = "shell_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("shell_sessions.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    kind: Mapped[str] = mapped_column(String(8))  # in | out | cmd | block | sys
    data: Mapped[str] = mapped_column(Text)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    username: Mapped[str] = mapped_column(String(64), default="")
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(255), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    ip: Mapped[str] = mapped_column(String(64), default="")
    success: Mapped[bool] = mapped_column(Boolean, default=True)


# ---------------------------------------------------------------- 보안 설정 파일 일괄 배포 (master)
class Deployment(Base):
    __tablename__ = "deployments"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    filename: Mapped[str] = mapped_column(String(255))
    shell: Mapped[str] = mapped_column(String(16))  # sh | cmd | powershell
    encoding: Mapped[str] = mapped_column(String(8), default="utf8")  # cmd: ansi(CP949) 로 변환해 실행
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer, default=0)
    script: Mapped[str] = mapped_column(Text)  # 실제로 실행한 내용 그대로 보관
    reason: Mapped[str] = mapped_column(Text, default="")
    timeout: Mapped[int] = mapped_column(Integer, default=600)
    status: Mapped[str] = mapped_column(String(16), default="running")  # running | done
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DeploymentRun(Base):
    __tablename__ = "deployment_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    deployment_id: Mapped[int] = mapped_column(ForeignKey("deployments.id", ondelete="CASCADE"), index=True)
    target_id: Mapped[int] = mapped_column(Integer)  # 서버가 삭제돼도 이력은 남김 (FK 없음)
    target_name: Mapped[str] = mapped_column(String(255), default="")
    target_ip: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending | running | ok | failed | skipped
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    stdout: Mapped[str] = mapped_column(Text, default="")
    stderr: Mapped[str] = mapped_column(Text, default="")
    message: Mapped[str] = mapped_column(String(500), default="")
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ---------------------------------------------------------------- 외부 연동 API 토큰 (master 가 발급)
class ApiToken(Base):
    __tablename__ = "api_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)  # SHA-256, 원문은 저장하지 않음
    prefix: Mapped[str] = mapped_column(String(16))  # 화면 표시용 앞자리
    allowed_cidrs: Mapped[list] = mapped_column(JSON, default=list)  # 비우면 어디서나
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_ip: Mapped[str] = mapped_column(String(64), default="")
    use_count: Mapped[int] = mapped_column(Integer, default=0)


# ---------------------------------------------------------------- 자동 조치 (master)
class FixJob(Base):
    """미리보기 → 적용 → 되돌리기를 각각 하나의 작업으로 남긴다. source_id 가 바로 앞 단계 작업."""
    __tablename__ = "fix_jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    mode: Mapped[str] = mapped_column(String(16))  # preview | apply | rollback
    status: Mapped[str] = mapped_column(String(16), default="running")  # running | done | canceled
    source_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    params: Mapped[dict] = mapped_column(JSON, default=dict)  # {팩: {이름: 값}}
    verify_job_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # 적용·되돌리기 뒤 재점검 작업
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FixScript(Base):
    """실행한 조치 스크립트 원문. 같은 내용은 한 번만 저장하고 모드·토큰 자리만 실행할 때 채운다."""
    __tablename__ = "fix_scripts"
    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    shell: Mapped[str] = mapped_column(String(16))
    body: Mapped[str] = mapped_column(Text)


class FixRun(Base):
    """조치 작업 × 서버 × 점검 팩. token 은 서버에 남는 백업 폴더 이름이며 세 단계가 같은 값을 쓴다."""
    __tablename__ = "fix_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("fix_jobs.id", ondelete="CASCADE"), index=True)
    source_run_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    target_id: Mapped[int] = mapped_column(Integer)  # 서버가 삭제돼도 이력은 남김 (FK 없음)
    target_name: Mapped[str] = mapped_column(String(255), default="")
    target_ip: Mapped[str] = mapped_column(String(64), default="")
    pack_key: Mapped[str] = mapped_column(String(64))
    token: Mapped[str] = mapped_column(String(64))
    script_sha: Mapped[str] = mapped_column(String(64))
    timeout: Mapped[int] = mapped_column(Integer, default=1800)
    confirmed: Mapped[list] = mapped_column(JSON, default=list)  # 점검자가 사용 안 함으로 확인해 조치하는 항목 코드
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending | running | ok | failed | skipped | canceled
    message: Mapped[str] = mapped_column(String(500), default="")
    stdout: Mapped[str] = mapped_column(Text, default="")
    stderr: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FixResult(Base):
    __tablename__ = "fix_results"
    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("fix_runs.id", ondelete="CASCADE"), index=True)
    code: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(255), default="")
    severity: Mapped[str] = mapped_column(String(8), default="")
    before_status: Mapped[str] = mapped_column(String(16), default="")  # 미리보기를 만들 때의 점검 판정
    status: Mapped[str] = mapped_column(String(16), default="")  # CHANGED PLANNED NOCHANGE SKIP INUSE(사용 흔적 있음) FAILED (빈 값 = 아직)
    decision: Mapped[str] = mapped_column(String(8), default="")  # INUSE 항목의 점검자 결정: keep(사용 중, 그대로 둠) | fix(사용 안 함, 조치)
    decided_by: Mapped[str] = mapped_column(String(64), default="")
    message: Mapped[str] = mapped_column(Text, default="")
