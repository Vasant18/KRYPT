# syntax=docker/dockerfile:1
# Two small images from one build: `kryptd` (the server) and `krypt` (the client
# and key tool).  docker build --target kryptd -t krypt/kryptd .

FROM golang:1.27.4 AS build
WORKDIR /src
COPY . .
ARG VERSION=dev
ARG COMMIT=
ARG DATE=
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags "-s -w \
      -X github.com/Vasant18/krypt/internal/version.Version=${VERSION} \
      -X github.com/Vasant18/krypt/internal/version.Commit=${COMMIT} \
      -X github.com/Vasant18/krypt/internal/version.Date=${DATE}" \
    -o /out/ ./cmd/krypt ./cmd/kryptd

FROM alpine:3.21 AS base
RUN adduser -D -H -u 65532 -s /sbin/nologin krypt \
 && mkdir -p /data /config /keys /work \
 && chown 65532:65532 /data /config /keys /work

FROM base AS kryptd
COPY --from=build /out/kryptd /usr/local/bin/kryptd
USER 65532:65532
VOLUME ["/data", "/config"]
EXPOSE 7900
ENTRYPOINT ["kryptd"]
CMD ["-dir", "/data", "-vaults", "/config/vaults.json", "-cert", "/config/server.crt", "-key", "/config/server.key", "-listen", "0.0.0.0:7900"]
HEALTHCHECK --interval=30s --timeout=6s --start-period=5s --retries=3 \
  CMD ["kryptd", "health", "-addr", "127.0.0.1:7900", "-cert", "/config/server.crt"]

FROM base AS krypt
COPY --from=build /out/krypt /usr/local/bin/krypt
USER 65532:65532
ENV HOME=/keys
WORKDIR /work
ENTRYPOINT ["krypt"]
