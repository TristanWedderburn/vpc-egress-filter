FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/vpc-egress-filter .
# Distroless has no shell, so create the writable log directory here.
RUN mkdir -p /out/log

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/vpc-egress-filter /vpc-egress-filter
COPY --from=build --chown=65532:65532 /out/log /var/log/egress
COPY allowlist.yaml /etc/egress/allowlist.yaml
ENV ALLOWLIST_PATH=/etc/egress/allowlist.yaml \
    AUDIT_LOG_PATH=/var/log/egress/audit.log
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/vpc-egress-filter"]
