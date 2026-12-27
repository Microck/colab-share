package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Microck/colab-share/internal/web"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	g := &web.Gateway{
		Name:      os.Getenv("COLAB_SHARE_NAME"),
		SSHAddr:   os.Getenv("COLAB_SHARE_SSH_ADDR"),
		StatusURL: "http://broker:8787/share",
		StaticDir: "/www",
	}
	go g.Run(ctx)
	srv := &http.Server{Addr: ":8080", Handler: g.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Printf("colab-share web page on %s", srv.Addr)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
