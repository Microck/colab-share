# Release runbook

A release is a `vX.Y.Z` tag on `main` and a GitHub release with binaries. The tag also becomes the version for `go install ...@latest`. The Go module proxy keeps every published version, so never move, delete or reuse a tag. Fix a bad release with a new patch version.

## 1. Pick the version

- patch for fixes
- minor for new features, and for breaking changes while the version is below 1.0
- major for breaking changes after that

Go rejects a `v2.0.0` tag for the current module path. Before a v2 release, change the path in `go.mod`, every import and the `LDFLAGS` line of the `Makefile` to `github.com/Microck/colab-share/v2`, and use the new path in `README.md` and step 5. The same applies to each later major version.

Check that the version is new.

```sh
git ls-remote --tags origin
gh release list
```

## 2. Validate

Start from a clean checkout of the merged `main` commit.

```sh
go mod verify
go vet ./...
go test -race ./internal/...
go test -count=1 -timeout 60m ./tests/...
gitleaks dir .
```

The tests in `./tests` need Docker, OpenSSH and internet access. `TestWebLink` opens a real Cloudflare quick tunnel. Cloudflare can take 20 minutes or more to publish it, so a slow run is not a failure. Run both tests again with `COLAB_SHARE_RUNTIME=podman`.

Open a `--web` share in a real browser when the page, the gateway or the tunnel changed. Upload a file, download it, reload the page and close the share.

If `google-colab-cli` was upgraded, check the hook in `Dockerfile.sandbox` against its source first.

## 3. Build

```sh
make clean
make cross-build VERSION=vX.Y.Z
(cd dist && sha256sum colab-share-* > SHA256SUMS)
```

macOS has no `sha256sum`. Use `shasum -a 256` there, here and in step 5.

Run the binary for your own machine with `--version`. It must print `vX.Y.Z`. The macOS binaries are not notarized, so macOS blocks them when they come from a browser download.

## 4. Publish

Write the notes for people who use the tool. Leave out refactoring, tests and other internal changes. Say what a host must do differently, if anything.

```sh
git tag -a vX.Y.Z -m "vX.Y.Z" <merged commit>
git push origin vX.Y.Z
gh release create vX.Y.Z --verify-tag --latest --title "colab-share vX.Y.Z" --notes-file notes.md dist/*
```

## 5. Verify

```sh
gh release download vX.Y.Z --dir check && (cd check && sha256sum -c SHA256SUMS)
GOBIN="$PWD/check" go install github.com/Microck/colab-share/cmd/colab-share@vX.Y.Z
check/colab-share --version
```

Check that the tag points at the validated commit. If the module proxy can't find the version yet, wait a few minutes and try again.
