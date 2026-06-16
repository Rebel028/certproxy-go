# ---- build ----
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go .
# Static binary, no cgo, stripped.
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /certproxy .

# ---- runtime: scratch ----
# We need CA roots so the proxy can verify the UPSTREAM server's TLS cert.
FROM alpine:3.20 AS certs
RUN apk add --no-cache ca-certificates

FROM scratch
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /certproxy /certproxy
# Cert + key arrive at runtime as secrets at /run/secrets/*. Nothing baked in.
EXPOSE 8080
ENTRYPOINT ["/certproxy"]
