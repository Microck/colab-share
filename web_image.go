// Package colabshare holds the source files for the web page's image. They live
// here because go:embed can't reach go.mod and go.sum from a subdirectory.
package colabshare

import "embed"

//go:embed go.mod go.sum internal/web/Dockerfile internal/web/gateway.go internal/web/cmd internal/web/client internal/web/static
var WebImage embed.FS
