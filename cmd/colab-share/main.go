package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Microck/colab-share/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	app := cli.NewApp()
	os.Exit(app.Run(ctx, os.Args[1:]))
}
