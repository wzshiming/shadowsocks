package shadowsocks

import (
	"bytes"
	"context"
	"fmt"
	"github.com/wzshiming/shadowsocks/internal/socks"
	"net"
	"sync"
)

// maxPacketSize holds any UDP packet.
const maxPacketSize = 64 * 1024

var packetBuffers = sync.Pool{New: func() any { return new([maxPacketSize]byte) }}

// getPacketBytes returns a buffer for a whole packet and what gives it back.
// It is of p unless the buffers of p, which TCP uses as well, are too small.
func getPacketBytes(p BytesPool) (buf []byte, release func()) {
	if p != nil {
		buf := p.Get()
		if len(buf) >= maxPacketSize {
			return buf, func() { p.Put(buf) }
		}
		p.Put(buf)
	}
	b := packetBuffers.Get().(*[maxPacketSize]byte)
	return b[:], func() { packetBuffers.Put(b) }
}

type ListenPacket interface {
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
}

// decryptPacket decrypts src to dist. The address of the packet may be that of
// a domain name, see toUDPAddr.
func decryptPacket(c PacketDecrypter, p BytesPool, dist, src []byte) (n int, addr *Addr, err error) {
	plain, release := getPacketBytes(p)
	defer release()
	i, err := c.Decrypt(plain, src)
	if err != nil {
		return 0, nil, err
	}
	buf := bytes.NewBuffer(plain[:i])
	addr, err = socks.ReadAddr(buf)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrInvalidPacket, err)
	}
	return copy(dist, buf.Bytes()), addr, nil
}

func encryptPacket(c PacketEncrypter, p BytesPool, dist, src []byte, addr net.Addr) (n int, err error) {
	a, err := socks.ParseAddr(addr.String())
	if err != nil {
		return 0, err
	}
	buf, release := getPacketBytes(p)
	defer release()
	plain, err := socks.AppendAddr(buf[:0], a)
	if err != nil {
		return 0, err
	}
	plain = append(plain, src...)
	i, err := c.Encrypt(dist, plain)
	if err != nil {
		return 0, err
	}
	return i, nil
}

func toUDPAddr(addr net.Addr) (net.Addr, error) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return addr, nil
	case *Addr:
		if a.IP == nil {
			// FQDN address, needs resolving.
			return net.ResolveUDPAddr("udp", a.Address())
		}
		return &net.UDPAddr{IP: a.IP, Port: a.Port}, nil
	default:
		return net.ResolveUDPAddr("udp", addr.String())
	}
}
