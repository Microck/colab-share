package broker

import "embed"

// BuildAssets bundles the exact stdlib-only broker source and Dockerfile so
// colab-share can build the ~7MB scratch broker image without a repo checkout.
//
//go:embed server.go proxy.go meter.go cmd/main.go Dockerfile
var BuildAssets embed.FS
