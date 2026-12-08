# syntax=docker/dockerfile:1
FROM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/fpctl ./cmd/fpctl

FROM alpine:3.22
# git: the hardened git layer (gitops/hardened.go) shells out to it; ca-certificates: TLS to Sentry/GitHub/LLM APIs.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates git && adduser -D -u 10001 flowpilot && mkdir -p /work && chown flowpilot /work
COPY --from=build /out/api /out/fpctl /usr/local/bin/
USER 10001
ENV HTTP_ADDR=:8080 FLOWPILOT_WORKDIR=/work
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=5 CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/api"]
