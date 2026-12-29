# The server, the agent and the SAML bridge in one image without a shell or a package manager.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS TARGETARCH VERSION=devel
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN sh scripts/licenses.sh > /licenses.txt
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$VERSION" -o /out/ ./cmd/wardreeve ./cmd/wardreeve-saml

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/ /
COPY --from=build /licenses.txt /src/LICENSE /src/NOTICE /licenses/
USER 65532:65532
ENV WARDREEVE_LISTEN=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s CMD ["/wardreeve", "healthcheck"]
ENTRYPOINT ["/wardreeve"]
CMD ["serve"]
