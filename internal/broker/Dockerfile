# syntax=docker/dockerfile:1
FROM docker.io/library/golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY internal/broker/server.go internal/broker/proxy.go internal/broker/meter.go ./internal/broker/
COPY internal/broker/cmd/main.go ./internal/broker/cmd/main.go
RUN --mount=type=cache,target=/root/.cache/go-build CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /colab-share-broker ./internal/broker/cmd

RUN mkdir /policy

FROM scratch
COPY --from=build --chown=65532:65532 /policy /var/lib/colab-share
VOLUME ["/var/lib/colab-share"]
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /colab-share-broker /colab-share-broker
USER 65532:65532
EXPOSE 8787 8788
ENTRYPOINT ["/colab-share-broker"]
