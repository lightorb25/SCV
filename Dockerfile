# 서버 보안 취약점 점검 시스템 - 매니저 이미지 (웹 UI + API + 에이전트 배포본 포함)

# ---- 에이전트: 표준 빌드 (Linux 커널 3.2+, Windows 10 / Server 2016+)
FROM golang:1.24 AS agent-std
WORKDIR /src
# vendor/ 포함 → Go 빌드에 인터넷 불필요
COPY agent/ ./
ARG AGENT_VERSION=1.2.0
RUN mkdir -p /out && \
    CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -mod=vendor -trimpath -ldflags "-s -w -X main.Version=${AGENT_VERSION}" -o /out/hs-agent-linux-amd64 ./cmd/hs-agent && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -mod=vendor -trimpath -ldflags "-s -w -X main.Version=${AGENT_VERSION}" -o /out/hs-agent-windows-amd64.exe ./cmd/hs-agent

# ---- 에이전트: 레거시 Linux (CentOS/RHEL/Oracle 6, 커널 2.6.32) - Go 1.23 이 마지막 지원
FROM golang:1.23 AS agent-legacy-linux
WORKDIR /src
# vendor/ 포함 → Go 빌드에 인터넷 불필요
COPY agent/ ./
ARG AGENT_VERSION=1.2.0
RUN mkdir -p /out && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=vendor -trimpath -ldflags "-s -w -X main.Version=${AGENT_VERSION}-legacy" -o /out/hs-agent-linux-amd64-legacy ./cmd/hs-agent && \
    CGO_ENABLED=0 GOOS=linux GOARCH=386   go build -mod=vendor -trimpath -ldflags "-s -w -X main.Version=${AGENT_VERSION}-legacy" -o /out/hs-agent-linux-386-legacy ./cmd/hs-agent

# ---- 에이전트: 레거시 Windows (Server 2008 R2 / 2012 / 2012 R2) - Go 1.20 이 마지막 지원
FROM golang:1.20 AS agent-legacy-win
WORKDIR /src
# vendor/ 포함 → Go 빌드에 인터넷 불필요
COPY agent/ ./
ARG AGENT_VERSION=1.2.0
RUN mkdir -p /out && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -mod=vendor -trimpath -ldflags "-s -w -X main.Version=${AGENT_VERSION}-legacy" -o /out/hs-agent-windows-amd64-legacy.exe ./cmd/hs-agent && \
    CGO_ENABLED=0 GOOS=windows GOARCH=386   go build -mod=vendor -trimpath -ldflags "-s -w -X main.Version=${AGENT_VERSION}-legacy" -o /out/hs-agent-windows-386-legacy.exe ./cmd/hs-agent

# ---- 설치 패키지 도구 (rpm/deb 생성용 nfpm)
FROM golang:1.27 AS tools
RUN CGO_ENABLED=0 go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.1

# ---- 웹 UI
FROM node:22-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ---- 매니저
FROM python:3.12-slim
ARG AGENT_VERSION=1.2.0
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HS_AGENT_VERSION=${AGENT_VERSION}
WORKDIR /opt/manager
COPY manager/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY manager/ ./
COPY --from=web /web/dist ./web_dist
COPY --from=agent-std /out/ ./agent_dist/
COPY --from=agent-legacy-linux /out/ ./agent_dist/
COPY --from=agent-legacy-win /out/ ./agent_dist/
COPY --from=tools /go/bin/nfpm /usr/local/bin/nfpm
RUN install -m 0755 /opt/manager/svc-recover.sh /usr/local/bin/svc-recover
RUN useradd -r -u 1000 -d /opt/manager hsmgr && mkdir -p /data && chown -R hsmgr /data /opt/manager/data 2>/dev/null || chown -R hsmgr /data
USER hsmgr
EXPOSE 8443
ENTRYPOINT ["python", "-m", "app.serve"]
