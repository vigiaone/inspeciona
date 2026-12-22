# --- build -------------------------------------------------------------------
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.* VERSION ./
RUN go mod download
COPY *.go CHANGELOG.md openapi.yaml ./
COPY internal ./internal
COPY templates ./templates
COPY assets ./assets
ARG BUILD=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.build=${BUILD}" -o /inspeciona .

# --- runtime -----------------------------------------------------------------
# distroless static: no shell, ca-certs and a nonroot user.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /inspeciona /inspeciona
USER 65532:65532
EXPOSE 8080
# -healthcheck follows INSPECIONA_LISTEN, so changing the port keeps the check right. The worker
# (`inspeciona worker`) has no server unless headless (report.go): its compose service turns it off.
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD ["/inspeciona", "-healthcheck"]
ENTRYPOINT ["/inspeciona"]
