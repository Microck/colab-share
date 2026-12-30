//go:build js && wasm

// This is the SSH client that runs in the guest's browser. SSH is encrypted here
// and in the sandbox, so the tunnel between them carries only ciphertext.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"path"
	"strings"
	"syscall/js"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// A separate tmux server keeps the shell running when the page disconnects.
const shellCommand = "exec tmux -L web -f /etc/colab-share/web-tmux.conf new-session -A -s web"

const replyTimeout = 20 * time.Second

// invite is the part of a cs1_ token the page needs. See internal/invite.
type invite struct {
	User    string `json:"u"`
	HostKey string `json:"h"`
	KeySeed string `json:"k"`
}

func main() {
	js.Global().Set("colabShare", map[string]any{
		"connect": async(func(args []js.Value) (any, error) { return connect(args[0].String(), args[1].String()) }),
	})
	js.Global().Call("clientReady")
	select {}
}

func parseInvite(token string) (*invite, ssh.Signer, ssh.PublicKey, error) {
	bad := errors.New("incomplete")
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "cs1_"))
	if err != nil {
		return nil, nil, nil, bad
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, nil, bad
	}
	raw, err = io.ReadAll(io.LimitReader(gz, 64<<10))
	if err != nil {
		return nil, nil, nil, bad
	}
	var inv invite
	if json.Unmarshal(raw, &inv) != nil {
		return nil, nil, nil, bad
	}
	seed, err := base64.RawURLEncoding.DecodeString(inv.KeySeed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, nil, nil, bad
	}
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		return nil, nil, nil, err
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(inv.HostKey))
	if err != nil {
		return nil, nil, nil, bad
	}
	return &inv, signer, hostKey, nil
}

func connect(url, token string) (any, error) {
	inv, signer, hostKey, err := parseInvite(token)
	if err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithTimeout(context.Background(), replyTimeout)
	defer cancel()
	ws, _, err := websocket.Dial(dialCtx, url, nil)
	if err != nil {
		return nil, err
	}
	conn := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	sshConn, channels, requests, err := handshake(conn, &ssh.ClientConfig{
		User:            inv.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(hostKey),
		// Without this, the server may offer a key type the invite can't pin.
		HostKeyAlgorithms: []string{hostKey.Type()},
	})
	if err != nil {
		go conn.Close()
		// Two failures that reconnecting can't fix.
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, errors.New("rejected")
		}
		if strings.Contains(err.Error(), "host key mismatch") {
			return nil, errors.New("mismatch")
		}
		return nil, err
	}
	client := ssh.NewClient(sshConn, channels, requests)
	go removeAbandoned(client)
	// Go keeps each callback, and all it refers to, until it is released.
	var callbacks []js.Func
	expose := func(fn js.Func) js.Func {
		callbacks = append(callbacks, fn)
		return fn
	}
	return map[string]any{
		"shell": expose(async(func(args []js.Value) (any, error) {
			return shell(client, args[0].Int(), args[1].Int(), args[2], expose)
		})),
		"upload":   expose(async(func(args []js.Value) (any, error) { return nil, upload(client, args[0].String(), args[1]) })),
		"list":     expose(async(func(args []js.Value) (any, error) { return list(client, args[0].String()) })),
		"download": expose(async(func(args []js.Value) (any, error) { return nil, download(client, args[0].String(), args[1]) })),
		"wait":     expose(async(func([]js.Value) (any, error) { return nil, waitUntilLost(client) })),
		// The page must not use the connection or its shell after this.
		"close": expose(js.FuncOf(func(js.Value, []js.Value) any {
			go client.Close()
			for _, callback := range callbacks {
				callback.Release()
			}
			return nil
		})),
	}, nil
}

// Closing a WebSocket waits for the other side, which can take a minute on a dead
// network. So the functions below return when time is up and close it afterwards.

func handshake(conn net.Conn, config *ssh.ClientConfig) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	type result struct {
		conn     ssh.Conn
		channels <-chan ssh.NewChannel
		requests <-chan *ssh.Request
		err      error
	}
	done := make(chan result, 1)
	go func() {
		var r result
		r.conn, r.channels, r.requests, r.err = ssh.NewClientConn(conn, "sandbox", config)
		done <- r
	}()
	select {
	case r := <-done:
		return r.conn, r.channels, r.requests, r.err
	case <-time.After(replyTimeout):
		return nil, nil, nil, errors.New("the sandbox did not answer")
	}
}

// waitUntilLost returns when the connection ends or stops answering, for example
// after the guest changes networks. The browser can take minutes to notice that.
func waitUntilLost(client *ssh.Client) error {
	ended := make(chan error, 1)
	go func() { ended <- client.Wait() }()
	for {
		select {
		case err := <-ended:
			return err
		case <-time.After(15 * time.Second):
		}
		answered := make(chan error, 1)
		go func() {
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			answered <- err
		}()
		select {
		case err := <-answered:
			if err != nil {
				return err
			}
		case <-time.After(replyTimeout):
			return errors.New("the connection stopped answering")
		}
	}
}

// shell attaches to the page's tmux session. It calls onData with each chunk and
// waits for the returned promise, so a fast program can't flood the browser.
func shell(client *ssh.Client, cols, rows int, onData js.Value, expose func(js.Func) js.Func) (any, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	if err := session.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{}); err != nil {
		return nil, err
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := session.Start(shellCommand); err != nil {
		return nil, err
	}
	// JavaScript callbacks can't block, so one goroutine writes in order.
	input := make(chan string, 1024)
	ended := make(chan struct{})
	go func() {
		for {
			select {
			case text := <-input:
				if _, err := io.WriteString(stdin, text); err != nil {
					return
				}
			case <-ended:
				return
			}
		}
	}()
	go func() {
		_, _ = io.Copy(sink(onData), stdout)
		close(ended)
		_ = client.Close() // the shell ended, so let the page open a new one
	}()
	return map[string]any{
		"write": expose(js.FuncOf(func(_ js.Value, args []js.Value) any {
			select {
			case input <- args[0].String():
			default: // the connection is stuck, so drop typing instead of the page
			}
			return nil
		})),
		"resize": expose(js.FuncOf(func(_ js.Value, args []js.Value) any {
			cols, rows := args[0].Int(), args[1].Int()
			go session.WindowChange(rows, cols)
			return nil
		})),
	}, nil
}

// abandoned lists this page's unfinished uploads that a dropped connection left in
// the sandbox. Go runs on one thread here, so it needs no lock.
var abandoned []string

func removeAbandoned(client *ssh.Client) {
	if len(abandoned) == 0 {
		return
	}
	files, err := sftp.NewClient(client)
	if err != nil {
		return
	}
	defer files.Close()
	paths := abandoned
	abandoned = nil
	for _, partial := range paths {
		if err := files.Remove(partial); err != nil && !errors.Is(err, fs.ErrNotExist) {
			abandoned = append(abandoned, partial)
		}
	}
}

// upload saves to a hidden temporary name first, so a dropped connection can't
// leave half a file under the real one. next returns the following chunk or null.
func upload(client *ssh.Client, name string, next js.Value) (err error) {
	files, err := sftp.NewClient(client, sftp.UseConcurrentWrites(true))
	if err != nil {
		return err
	}
	defer files.Close()
	partial := path.Join("work", ".upload-"+rand.Text())
	file, err := files.Create(partial)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = file.Close()
			if files.Remove(partial) != nil {
				abandoned = append(abandoned, partial)
			}
		}
	}()
	for {
		chunk, err := await(next.Invoke())
		if err != nil {
			return err
		}
		if chunk.IsNull() {
			break
		}
		data := make([]byte, chunk.Length())
		js.CopyBytesToGo(data, chunk)
		if _, err := file.Write(data); err != nil {
			return err
		}
	}
	if err := file.Close(); err != nil {
		return err
	}
	return files.PosixRename(partial, path.Join("work", path.Base(name)))
}

func list(client *ssh.Client, dir string) (any, error) {
	files, err := sftp.NewClient(client)
	if err != nil {
		return nil, err
	}
	defer files.Close()
	entries, err := files.ReadDir(path.Join("work", path.Clean("/"+dir)))
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		out = append(out, map[string]any{"name": entry.Name(), "size": entry.Size(), "dir": entry.IsDir()})
	}
	return out, nil
}

func download(client *ssh.Client, name string, onData js.Value) error {
	files, err := sftp.NewClient(client)
	if err != nil {
		return err
	}
	defer files.Close()
	file, err := files.Open(path.Join("work", path.Clean("/"+name)))
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.WriteTo(sink(onData))
	return err
}

// sink hands bytes to a JavaScript function that returns a promise.
type sink js.Value

func (s sink) Write(data []byte) (int, error) {
	chunk := js.Global().Get("Uint8Array").New(len(data))
	js.CopyBytesToJS(chunk, data)
	if _, err := await(js.Value(s).Invoke(chunk)); err != nil {
		return 0, err
	}
	return len(data), nil
}

func await(promise js.Value) (js.Value, error) {
	type outcome struct {
		value js.Value
		err   error
	}
	done := make(chan outcome, 1)
	ok := js.FuncOf(func(_ js.Value, args []js.Value) any {
		done <- outcome{value: args[0]}
		return nil
	})
	defer ok.Release()
	failed := js.FuncOf(func(_ js.Value, args []js.Value) any {
		done <- outcome{err: errors.New(js.Global().Call("String", args[0]).String())}
		return nil
	})
	defer failed.Release()
	js.Global().Get("Promise").Call("resolve", promise).Call("then", ok, failed)
	got := <-done
	return got.value, got.err
}

// async exposes a blocking Go function as one that returns a promise.
func async(fn func([]js.Value) (any, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		var start js.Func
		start = js.FuncOf(func(_ js.Value, settle []js.Value) any {
			go func() {
				defer start.Release()
				value, err := fn(args)
				if err != nil {
					settle[1].Invoke(js.Global().Get("Error").New(err.Error()))
					return
				}
				settle[0].Invoke(value)
			}()
			return nil
		})
		return js.Global().Get("Promise").New(start)
	})
}
