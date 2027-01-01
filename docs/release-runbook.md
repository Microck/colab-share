# Release runbook

A release is a `vX.Y.Z` tag on `main` with matching GitHub binaries and an npm package at `X.Y.Z`. The tag also becomes the version for `go install ...@latest`. The Go module proxy keeps every published version, so never move, delete or reuse a tag. Fix a bad release with a new patch version.

## 1. Pick the version

- patch for fixes
- minor for new features, and for breaking changes while the version is below 1.0
- major for breaking changes after that

Go rejects a `v2.0.0` tag for the current module path. Before a v2 release, change the path in `go.mod`, every import and the `LDFLAGS` line of the `Makefile` to `github.com/Microck/colab-share/v2`, and use the new path in `README.md` and step 5. The same applies to each later major version.

Check that the version is new.

```sh
git ls-remote --tags origin
gh release list
npm view colab-share versions --json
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
(cd dist && shasum -a 256 colab-share-* > SHA256SUMS)
```

Run the binary for your own machine with `--version`. It must print `vX.Y.Z`. The macOS binaries are not notarized, so macOS blocks them when they come from a browser download.

## 4. Publish on GitHub

Write the notes for people who use the tool. Leave out refactoring, tests and other internal changes. Say what a host must do differently, if anything.

```sh
git tag -a vX.Y.Z -m "vX.Y.Z" <merged commit>
git push origin vX.Y.Z
gh release create vX.Y.Z --verify-tag --latest --title "colab-share vX.Y.Z" --notes-file notes.md dist/*
```

## 5. Verify GitHub and Go

```sh
gh release download vX.Y.Z --dir check && (cd check && shasum -a 256 -c SHA256SUMS)
GOBIN="$PWD/check" go install github.com/Microck/colab-share/cmd/colab-share@vX.Y.Z
check/colab-share --version
```

Check that the tag points at the validated commit. If the module proxy can't find the version yet, wait a few minutes and try again.

## 6. Pack and test npm

Run these commands from the repository root in the same Bash session on Linux or macOS. Replace `vX.Y.Z` with the tag you just verified. Check that `npm whoami` shows the intended publisher and that the registry is `https://registry.npmjs.org/`.

```sh
npm whoami
npm config get registry
```

The launcher and manifest live in the published npm package. Reuse just those two files from the previous release. Review them before packing. Take all five binaries from step 5 and check them against the release checksums.

```sh
set -e
tag=vX.Y.Z
version=${tag#v}
work=$(mktemp -d)
previous=$(npm pack colab-share@latest --ignore-scripts --silent --pack-destination "$work")
tar -xzf "$work/$previous" -C "$work" package/cli.cjs package/package.json
pkg="$work/package"
cat "$pkg/cli.cjs" "$pkg/package.json"
mkdir "$pkg/bin"
cp check/colab-share-{darwin,linux}-{amd64,arm64} check/colab-share-windows-amd64.exe "$pkg/bin/"
sums="$PWD/check/SHA256SUMS"
(cd "$pkg/bin" && shasum -a 256 -c "$sums")
chmod +x "$pkg/cli.cjs" "$pkg"/bin/*
sed -e "s|src=\".github/|src=\"https://raw.githubusercontent.com/Microck/colab-share/$tag/.github/|g" \
    -e "s|](docs/|](https://github.com/Microck/colab-share/blob/$tag/docs/|g" README.md > "$pkg/README.md"
(cd "$pkg" && npm pkg set version="$version" && npm pack --ignore-scripts --pack-destination "$work" --json > "$work/pack.json")
archive="$work/colab-share-$version.tgz"
tar -tzf "$archive"
npm install -g --prefix "$work/test" --ignore-scripts "$archive"
"$work/test/bin/colab-share" --version
"$work/test/bin/colab-share" --help
npm publish "$archive" --access public --tag latest --dry-run
```

Stop if the version differs from the tag, help fails, or the archive contains anything besides the five binaries, launcher, manifest and README.

## 7. Publish and verify npm

Publish the exact tarball you tested, then check the public registry.

```sh
npm publish "$archive" --access public --tag latest
npm view colab-share@latest version --prefer-online
```

If npm is still processing the upload, wait and repeat only the version check. Once `latest` matches `$version`, compare the registry integrity with the local tarball and test both install paths with a fresh cache.

```sh
expected=$(node -p "require(process.argv[1])[0].integrity" "$work/pack.json")
test "$(npm view colab-share@latest dist.integrity --prefer-online)" = "$expected"
npm install -g --prefix "$work/public" --cache "$work/cache" colab-share@latest
"$work/public/bin/colab-share" --version
npx --yes --cache "$work/cache" colab-share@latest --version
```

Both commands must print `colab-share vX.Y.Z`.
