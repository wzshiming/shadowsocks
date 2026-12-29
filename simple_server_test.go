package shadowsocks

import (
	"testing"
)

func TestSimpleServerHandshakeTimeout(t *testing.T) {
	server, err := NewSimpleServer("ss://aes-128-gcm:pass@127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if server.HandshakeTimeout <= 0 {
		t.Fatal("a client that stalls is never disconnected")
	}
}
