BINARY := colab-share
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.1.0-dev")
LDFLAGS := -s -w -X github.com/Microck/colab-share/internal/cli.Version=$(VERSION)

.PHONY: build install test test-unit test-e2e vet cross-build clean

build:
	@mkdir -p bin
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/colab-share

install:
	go install -trimpath -ldflags "$(LDFLAGS)" ./cmd/colab-share

# TestWebLink can wait 30 minutes for Cloudflare to publish its link.
test:
	go test -v -count=1 -timeout 60m ./...

test-unit:
	go test -v -count=1 ./internal/...

test-e2e:
	go test -v -count=1 -timeout 60m ./tests/...

vet:
	go vet ./...

cross-build:
	@mkdir -p dist
	GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64   ./cmd/colab-share
	GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64   ./cmd/colab-share
	GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-arm64  ./cmd/colab-share
	GOOS=darwin  GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-amd64  ./cmd/colab-share
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-windows-amd64.exe ./cmd/colab-share

clean:
	rm -rf bin dist
