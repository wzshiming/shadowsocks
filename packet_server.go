package shadowsocks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	// maxResolving bounds the sessions of a ServePacket call that resolve a
	// domain name at the same time. The packets of more are dropped.
	maxResolving = 256
	// maxQueued bounds the packets that wait for their session to open. More
	// are dropped.
	maxQueued = 64
)

type PacketServer struct {
	// ProxyNetwork network between a proxy server and a client
	ProxyNetwork string
	// ProxyAddress proxy server address
	ProxyAddress string
	// Context is default context
	Context context.Context
	// ProxyPacket specifies the optional dial function for
	// establishing the transport connection.
	ProxyPacket func(ctx context.Context, network, address string) (net.PacketConn, error)
	// CipherName is the name of the cipher
	CipherName string
	// Password use password authentication
	Password string
	// Cipher encrypts the traffic
	Cipher Cipher
	// IsResolve resolve domain name on locally
	IsResolve bool
	// Resolver optionally specifies an alternate resolver to use
	Resolver *net.Resolver
	// Timeout is the maximum amount of time a dial will wait for
	// a connect to complete. The default is no timeout
	Timeout time.Duration
	// Logger error log
	Logger Logger
	// BytesPool getting and returning temporary bytes
	BytesPool BytesPool

	connTableMut sync.Mutex
	connTable    map[sessionKey]*session
}

// sessionKey scopes a relay session to the ServePacket call that admitted it.
// dest is the target as the client names it, which may be a domain name.
type sessionKey struct {
	owner     *packetServer
	src, dest string
}

// session is guarded by connTableMut.
type session struct {
	last time.Time
	// conn reaches dest. Both are set once the session is open.
	conn net.PacketConn
	dest net.Addr
	// reply encrypts the packets sent back to the client, it follows the
	// latest packet of the client.
	reply PacketEncrypter
	// ready is set once ServePacket writes to conn itself. Until then the
	// packets wait in queue for the goroutine of the session.
	ready bool
	queue [][]byte
}

func NewPacketServer() *PacketServer {
	return &PacketServer{
		Context:      context.Background(),
		ProxyNetwork: "udp",
		connTable:    map[sessionKey]*session{},
	}
}

// ListenAndServe is used to create a listener and serve on it
func (p *PacketServer) ListenAndServe(network, addr string) error {
	var lc net.ListenConfig
	l, err := lc.ListenPacket(p.context(), network, addr)
	if err != nil {
		return err
	}
	return p.ServePacket(l)
}

// ServePacket reads the packets of conn and forwards them in the order they
// arrive. Each session has one goroutine, which opens it and then relays the
// replies.
func (p *PacketServer) ServePacket(conn net.PacketConn) error {
	ps := &packetServer{
		PacketConn: conn,
		BytesPool:  p.BytesPool,
		Encryptor:  p.Cipher,
		Logger:     p.Logger,
	}
	ctx, cancel := context.WithCancel(p.context())
	defer func() {
		cancel()
		p.evict(func(key sessionKey, _ *session) bool { return key.owner == ps })
	}()
	go p.gcTask(ctx)
	buf, release := getPacketBytes(p.BytesPool)
	defer release()
	for {
		n, src, target, reply, err := ps.readFrom(buf)
		if err != nil {
			return err
		}
		p.forward(ctx, ps, src, target, reply, buf[:n])
	}
}

func (p *PacketServer) gcTask(ctx context.Context) {
	tick := time.NewTicker(p.timeout())
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			p.gc()
		case <-ctx.Done():
			return
		}
	}
}

func (p *PacketServer) timeout() time.Duration {
	if p.Timeout == 0 {
		return time.Minute
	}
	return p.Timeout
}

func (p *PacketServer) gc() {
	deadline := time.Now().Add(-p.timeout())
	p.evict(func(_ sessionKey, sess *session) bool { return deadline.After(sess.last) })
}

// evict removes matching sessions from the table and closes them outside the lock.
func (p *PacketServer) evict(match func(sessionKey, *session) bool) {
	var evicted []*session
	p.connTableMut.Lock()
	for key, sess := range p.connTable {
		if match(key, sess) {
			delete(p.connTable, key)
			evicted = append(evicted, sess)
		}
	}
	p.connTableMut.Unlock()
	for _, sess := range evicted {
		// One that is still opening closes what it opens itself.
		if sess.conn != nil {
			sess.conn.Close()
		}
	}
}

func (p *PacketServer) proxyListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	proxyPacket := p.ProxyPacket
	if proxyPacket == nil {
		var listenConfig net.ListenConfig
		proxyPacket = listenConfig.ListenPacket
	}
	return proxyPacket(ctx, network, address)
}

// resolve returns the address of target. That of a domain name is an IPv4 one
// if there is any, as with net.ResolveUDPAddr.
func (p *PacketServer) resolve(ctx context.Context, target *Addr) (net.Addr, error) {
	if target.IP != nil {
		return &net.UDPAddr{IP: target.IP, Port: target.Port}, nil
	}
	resolver := p.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addrs, err := resolver.LookupIPAddr(ctx, target.Name)
	if err != nil {
		return nil, err
	}
	addr := addrs[0]
	for _, a := range addrs {
		if a.IP.To4() != nil {
			addr = a
			break
		}
	}
	return &net.UDPAddr{IP: addr.IP, Port: target.Port, Zone: addr.Zone}, nil
}

// forward sends a packet to target. It does not wait for a session to open:
// the packets of one that does are queued for its goroutine.
func (p *PacketServer) forward(ctx context.Context, conn *packetServer, src net.Addr, target *Addr, reply PacketEncrypter, payload []byte) {
	key := sessionKey{owner: conn, src: src.String(), dest: target.String()}

	p.connTableMut.Lock()
	sess := p.connTable[key]
	if sess == nil {
		if target.IP == nil {
			if conn.resolving >= maxResolving {
				p.connTableMut.Unlock()
				p.log(fmt.Errorf("from %v: too many domain names being resolved, dropping packet to %v", src, target))
				return
			}
			conn.resolving++
		}
		sess = &session{}
		p.connTable[key] = sess
		go p.serveSession(ctx, key, sess, src, target)
	}
	sess.last = time.Now()
	sess.reply = reply
	if !sess.ready {
		full := len(sess.queue) >= maxQueued
		if !full {
			sess.queue = append(sess.queue, bytes.Clone(payload))
		}
		p.connTableMut.Unlock()
		if full {
			p.log(fmt.Errorf("from %v: too many packets waiting, dropping packet to %v", src, target))
		}
		return
	}
	p.connTableMut.Unlock()

	// These no longer change once the session is ready.
	if _, err := sess.conn.WriteTo(payload, sess.dest); err != nil {
		p.log(err)
	}
}

// serveSession opens sess, sends the packets that waited for it and relays the
// replies until the session ends.
func (p *PacketServer) serveSession(ctx context.Context, key sessionKey, sess *session, src net.Addr, target *Addr) {
	defer p.drop(key, sess)

	dest, err := p.resolve(ctx, target)
	if target.IP == nil {
		p.connTableMut.Lock()
		key.owner.resolving--
		p.connTableMut.Unlock()
	}
	if err != nil {
		p.log(fmt.Errorf("from %v: %w", src, err))
		return
	}
	forward, err := p.proxyListenPacket(ctx, p.ProxyNetwork, ":0")
	if err != nil {
		p.log(err)
		return
	}

	p.connTableMut.Lock()
	if p.connTable[key] != sess {
		// The session ended while it was opening.
		p.connTableMut.Unlock()
		forward.Close()
		return
	}
	sess.conn, sess.dest = forward, dest
	for len(sess.queue) > 0 {
		queue := sess.queue
		sess.queue = nil
		p.connTableMut.Unlock()
		for _, payload := range queue {
			if _, err := forward.WriteTo(payload, dest); err != nil {
				p.log(err)
			}
		}
		p.connTableMut.Lock()
	}
	sess.ready = true
	p.connTableMut.Unlock()

	buf, release := getPacketBytes(p.BytesPool)
	defer release()
	want := dest.String()
	for {
		n, addr, err := forward.ReadFrom(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				p.log(err)
			}
			return
		}
		if addr.String() != want {
			continue
		}
		p.connTableMut.Lock()
		reply := sess.reply
		p.connTableMut.Unlock()
		if _, err := key.owner.writeTo(reply, buf[:n], dest, src); err != nil {
			// A reply that is too large does not end the session.
			p.log(err)
		}
	}
}

// drop removes sess, unless that is done already. Whoever removes the table
// entry closes the connection.
func (p *PacketServer) drop(key sessionKey, sess *session) {
	p.connTableMut.Lock()
	if p.connTable[key] != sess {
		p.connTableMut.Unlock()
		return
	}
	delete(p.connTable, key)
	p.connTableMut.Unlock()
	if sess.conn != nil {
		sess.conn.Close()
	}
}

func (p *PacketServer) log(err error) {
	if p.Logger != nil {
		p.Logger.Println(err)
	}
}

func (p *PacketServer) context() context.Context {
	if p.Context == nil {
		return context.Background()
	}
	return p.Context
}

type packetServer struct {
	net.PacketConn
	Encryptor Cipher
	BytesPool BytesPool
	Logger    Logger

	// resolving counts the sessions that resolve a domain name. Guarded by
	// PacketServer.connTableMut.
	resolving int
}

// readFrom reads the next valid packet. reply encrypts the packets sent back to its sender.
// requestDecrypter decrypts the requests a server receives and keeps the
// encrypter for the replies to the last one.
type requestDecrypter struct {
	cipher Cipher
	reply  PacketEncrypter
}

func (d *requestDecrypter) Decrypt(dist, src []byte) (n int, err error) {
	n, d.reply, err = d.cipher.ServerPacket(dist, src)
	return n, err
}

func (p *packetServer) readFrom(b []byte) (n int, ori net.Addr, addr *Addr, reply PacketEncrypter, err error) {
	buf, release := getPacketBytes(p.BytesPool)
	defer release()
	request := requestDecrypter{cipher: p.Encryptor}
	for {
		n, a, err := p.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, nil, nil, nil, err
		}
		n, addr, err = decryptPacket(&request, p.BytesPool, b, buf[:n])
		if err == nil {
			return n, a, addr, request.reply, nil
		}
		if !errors.Is(err, ErrInvalidPacket) {
			return 0, nil, nil, nil, err
		}
		if p.Logger != nil {
			p.Logger.Println(fmt.Errorf("from %v: %v", a, err))
		}
	}
}

func (p *packetServer) writeTo(reply PacketEncrypter, b []byte, ori, addr net.Addr) (n int, err error) {
	buf, release := getPacketBytes(p.BytesPool)
	defer release()
	n, err = encryptPacket(reply, p.BytesPool, buf, b, ori)
	if err != nil {
		return 0, err
	}
	_, err = p.PacketConn.WriteTo(buf[:n], addr)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}
