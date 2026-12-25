package shadowsocks_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/shadowsocks"
)

type clientKey struct{}

// TestConnContext checks that the dial for a connection gets the context ConnContext made for it.
func TestConnContext(t *testing.T) {
	server, err := shadowsocks.NewSimpleServer("ss://aes-256-gcm:secret@127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	clients := make(chan any, 1)
	server.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		return context.WithValue(ctx, clientKey{}, conn.RemoteAddr().String())
	}
	server.ProxyDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		clients <- ctx.Value(clientKey{})
		return nil, errors.New("refused by test")
	}
	if err := server.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	dialer, err := shadowsocks.NewDialer(server.ProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		conn, err := dialer.DialContext(t.Context(), "tcp", "192.0.2.1:80")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-clients:
			if got != conn.LocalAddr().String() {
				t.Errorf("client = %v, want %v", got, conn.LocalAddr())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("nothing was dialled")
		}
		conn.Close()
	}
}
