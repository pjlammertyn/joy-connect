# SPDX-License-Identifier: MPL-2.0
# Multi-stage static OCI Containerfile (CGO_ENABLED=0, distroless/static nonroot).
# Targets: engine, engine-slim, designer, viewer, mllp-proxy, all-in-one

FROM docker.io/library/node:26-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
COPY cmd/ /src/cmd/
RUN npm run build

FROM docker.io/library/golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
COPY --from=web-builder /src/cmd/joy-connect-designer/dist ./cmd/joy-connect-designer/dist
COPY --from=web-builder /src/cmd/joy-connect-viewer/dist ./cmd/joy-connect-viewer/dist

RUN GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -mod=readonly -tags slim -buildmode=c-shared -trimpath -ldflags="-s -w" -o internal/script/wasmguest/guest.wasm ./internal/script/wasmguest \
    && GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -mod=readonly -buildmode=c-shared -trimpath -ldflags="-s -w" -o internal/script/wasmguestjs/guest_js.wasm ./internal/script/wasmguestjs

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN MOD=$(go list -m) \
    && LDFLAGS="-s -w -X ${MOD}/internal/version.Version=${VERSION} -X ${MOD}/internal/version.Commit=${COMMIT} -X ${MOD}/internal/version.BuildDate=${BUILD_DATE}" \
    && mkdir -p /out \
    && CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "${LDFLAGS}" -o /out/joy-connect-engine ./cmd/joy-connect-engine \
    && CGO_ENABLED=0 go build -mod=readonly -trimpath -tags slim -ldflags "${LDFLAGS}" -o /out/joy-connect-engine-slim ./cmd/joy-connect-engine \
    && CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "${LDFLAGS}" -o /out/joy-connect-designer ./cmd/joy-connect-designer \
    && CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "${LDFLAGS}" -o /out/joy-connect-viewer ./cmd/joy-connect-viewer \
    && CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "${LDFLAGS}" -o /out/joy-connect-mllp-proxy ./cmd/joy-connect-mllp-proxy \
    && CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "${LDFLAGS}" -o /out/joy-connect-allinone ./cmd/joy-connect-allinone \
    && mkdir -p /var/lib/joy-connect

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS engine
LABEL org.opencontainers.image.title="joy-connect-engine" \
      org.opencontainers.image.licenses="MPL-2.0"
COPY --from=go-builder /out/joy-connect-engine /usr/local/bin/joy-connect-engine
VOLUME ["/var/lib/joy-connect"]
EXPOSE 8443 6661 11112
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/joy-connect-engine", "healthcheck", "--url", "https://127.0.0.1:8443/readyz", "--insecure-skip-verify"]
ENTRYPOINT ["/usr/local/bin/joy-connect-engine"]
CMD ["serve", "--config", "/etc/joy-connect/joy-connect.toml"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS engine-slim
LABEL org.opencontainers.image.title="joy-connect-engine-slim" \
      org.opencontainers.image.licenses="MPL-2.0"
COPY --from=go-builder /out/joy-connect-engine-slim /usr/local/bin/joy-connect-engine
VOLUME ["/var/lib/joy-connect"]
EXPOSE 8443 6661 11112
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/joy-connect-engine", "healthcheck", "--url", "https://127.0.0.1:8443/readyz", "--insecure-skip-verify"]
ENTRYPOINT ["/usr/local/bin/joy-connect-engine"]
CMD ["serve", "--config", "/etc/joy-connect/joy-connect.toml"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS designer
COPY --from=go-builder /out/joy-connect-designer /usr/local/bin/joy-connect-designer
EXPOSE 8444
ENTRYPOINT ["/usr/local/bin/joy-connect-designer"]
CMD ["serve", "--config", "/etc/joy-connect/designer.toml"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS viewer
COPY --from=go-builder /out/joy-connect-viewer /usr/local/bin/joy-connect-viewer
EXPOSE 8445
ENTRYPOINT ["/usr/local/bin/joy-connect-viewer"]
CMD ["serve", "--config", "/etc/joy-connect/viewer.toml"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS mllp-proxy
COPY --from=go-builder /out/joy-connect-mllp-proxy /usr/local/bin/joy-connect-mllp-proxy
EXPOSE 6662
ENTRYPOINT ["/usr/local/bin/joy-connect-mllp-proxy"]
CMD ["run", "--config", "/etc/joy-connect/mllp-proxy.toml"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS all-in-one
LABEL org.opencontainers.image.title="joy-connect-all-in-one" \
      org.opencontainers.image.licenses="MPL-2.0"
COPY --from=go-builder /out/joy-connect-allinone /usr/local/bin/joy-connect-allinone
COPY --from=go-builder /out/joy-connect-engine /usr/local/bin/joy-connect-engine
COPY --from=go-builder /out/joy-connect-designer /usr/local/bin/joy-connect-designer
COPY --from=go-builder /out/joy-connect-viewer /usr/local/bin/joy-connect-viewer
COPY --from=go-builder --chown=65532:65532 /var/lib/joy-connect /var/lib/joy-connect
VOLUME ["/var/lib/joy-connect"]
EXPOSE 8444 8445 8443 6661 11112
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["/usr/local/bin/joy-connect-engine", "healthcheck", "--url", "https://127.0.0.1:8443/readyz", "--insecure-skip-verify"]
ENTRYPOINT ["/usr/local/bin/joy-connect-allinone"]
CMD ["serve"]
