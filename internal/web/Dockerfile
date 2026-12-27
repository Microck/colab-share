# syntax=docker/dockerfile:1
FROM docker.io/library/golang:1.27-alpine AS build
WORKDIR /src
COPY . ./
ENV CGO_ENABLED=0
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod \
    go build -trimpath -ldflags="-s -w" -o /colab-share-web ./internal/web/cmd \
    && GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o internal/web/static/client.wasm ./internal/web/client
RUN gzip -9 internal/web/static/client.wasm \
    && cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" internal/web/static/

FROM scratch
COPY --from=build /src/internal/web/static /www
COPY --from=build /colab-share-web /colab-share-web
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/colab-share-web"]
