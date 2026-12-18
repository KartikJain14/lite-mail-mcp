FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -trimpath -ldflags="-s -w" -o /out/lite-mail-mcp ./cmd/lite-mail-mcp

FROM alpine:3.23
RUN apk add --no-cache ca-certificates \
    && mkdir -p /data \
    && chown 65532:65532 /data \
    && chmod 0700 /data
COPY --from=build /out/lite-mail-mcp /usr/local/bin/lite-mail-mcp
ENV DATA_DIR=/data LISTEN_ADDR=0.0.0.0:8080
USER 65532:65532
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["lite-mail-mcp", "healthcheck"]
ENTRYPOINT ["lite-mail-mcp"]
