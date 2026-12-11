FROM docker.io/library/golang:1.27.5@sha256:136941523eae697a27517a6ecc060bdb3638096779dc6159a0760eb4f784a0cd AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /frict-server ./cmd/frict-server

FROM scratch
# Roots for HTTPS to FCM.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /frict-server /frict-server
USER 65532:65532
ENTRYPOINT ["/frict-server"]
