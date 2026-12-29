package shadowsocks

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestPacketServerResolvesAside has a packet to a domain name that takes long to
// resolve not keep the packets after it waiting.
func TestPacketServerResolvesAside(t *testing.T) {
	release := make(chan struct{})
	forward := newFakePacketConn()
	p := NewPacketServer()
	p.Cipher = plainCipher{}
	p.Resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil, errBoom
		},
	}
	p.ProxyPacket = func(context.Context, string, string) (net.PacketConn, error) { return forward, nil }

	lc := newFakePacketConn()
	errc := make(chan error, 1)
	go func() { errc <- p.ServePacket(lc) }()
	lc.reads <- fakeRead{data: plainPacket(t, &Addr{Name: "slow.example.com", Port: 53}, "slow"), addr: srcAddr}
	lc.reads <- fakeRead{data: plainPacket(t, destAddr, "hi"), addr: srcAddr}

	select {
	case write := <-forward.writes:
		if string(write.data) != "hi" || write.addr.String() != destAddr.String() {
			t.Errorf("got %q to %v", write.data, write.addr)
		}
	case <-time.After(3 * time.Second):
		t.Error("the packet waits for the domain name of the one before it")
	}
	close(release)
	lc.reads <- fakeRead{err: errBoom}
	<-errc
}
