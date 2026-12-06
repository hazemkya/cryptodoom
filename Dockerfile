# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY probe/ ./probe/
COPY cmd/probe-server/ ./cmd/probe-server/

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/probe-server ./cmd/probe-server

FROM alpine:3.23
RUN apk add --no-cache ca-certificates tzdata && \
    adduser -D -u 10001 probe
COPY --from=build /out/probe-server /usr/local/bin/probe-server
USER 10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/probe-server"]
