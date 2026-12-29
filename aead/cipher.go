package aead

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"

	"github.com/wzshiming/shadowsocks"
	"github.com/wzshiming/shadowsocks/internal/kdf"
	"github.com/wzshiming/shadowsocks/internal/socks"
	"golang.org/x/crypto/hkdf"
)

var _zerononce [128]byte // read-only. 128 bytes is more than enough.

func RegisterCipher(method string, keyLen int, cipher func(key []byte) (cipher.AEAD, error)) {
	shadowsocks.RegisterCipher(method, func(password string) (shadowsocks.Cipher, error) {
		return &Cipher{Rand: rand.Reader, Key: kdf.KDF(password, keyLen), NewAEAD: cipher}, nil
	})
}

func hkdfSHA1(secret, salt, info, outkey []byte) {
	r := hkdf.New(sha1.New, secret, salt, info)
	io.ReadFull(r, outkey)
}

type Cipher struct {
	Rand    io.Reader
	Key     []byte
	NewAEAD func(key []byte) (cipher.AEAD, error)
}

func (c *Cipher) ClientConn(conn net.Conn, target *shadowsocks.Addr) (net.Conn, error) {
	addr, err := socks.AppendAddr(nil, target)
	if err != nil {
		return nil, err
	}
	conn = &cipherConn{Conn: conn, cipher: c}
	if _, err := conn.Write(addr); err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *Cipher) ServerConn(conn net.Conn) (net.Conn, *shadowsocks.Addr, error) {
	conn = &cipherConn{Conn: conn, cipher: c}
	target, err := socks.ReadAddr(conn)
	if err != nil {
		return nil, nil, err
	}
	return conn, target, nil
}

// ClientPacket returns the cipher itself: packets are independent of each
// other and requests and responses use the same format.
func (c *Cipher) ClientPacket() (shadowsocks.PacketSession, error) {
	return c, nil
}

func (c *Cipher) ServerPacket(dest, src []byte) (int, shadowsocks.PacketEncrypter, error) {
	n, err := c.Decrypt(dest, src)
	return n, c, err
}

func (c *Cipher) KeySize() int {
	return len(c.Key)
}

func (c *Cipher) SaltSize() int {
	if ks := c.KeySize(); ks > 16 {
		return ks
	}
	return 16
}

var sssubkey = []byte("ss-subkey")

func (c *Cipher) newEncrypt(salt []byte) (cipher.AEAD, error) {
	subkey := make([]byte, c.KeySize())
	hkdfSHA1(c.Key, salt, sssubkey, subkey)
	return c.NewAEAD(subkey)
}

func (c *Cipher) newDecrypt(salt []byte) (cipher.AEAD, error) {
	subkey := make([]byte, c.KeySize())
	hkdfSHA1(c.Key, salt, sssubkey, subkey)
	return c.NewAEAD(subkey)
}

func (c *Cipher) initReader(r io.Reader) (*cipherReader, error) {
	salt := make([]byte, c.SaltSize())
	_, err := io.ReadFull(r, salt)
	if err != nil {
		return nil, err
	}
	aead, err := c.newDecrypt(salt)
	if err != nil {
		return nil, err
	}
	return newCipherReader(r, aead), nil
}

func (c *Cipher) initWriter(w io.Writer) (*cipherWriter, error) {
	salt := make([]byte, c.SaltSize())
	_, err := io.ReadFull(c.Rand, salt)
	if err != nil {
		return nil, err
	}
	aead, err := c.newEncrypt(salt)
	if err != nil {
		return nil, err
	}
	_, err = w.Write(salt)
	if err != nil {
		return nil, err
	}
	return newCipherWriter(w, aead), nil
}

func (c *Cipher) Encrypt(dest, src []byte) (int, error) {
	saltSize := c.SaltSize()
	salt := dest[:saltSize]
	_, err := io.ReadFull(c.Rand, salt)
	if err != nil {
		return 0, err
	}
	aead, err := c.newEncrypt(salt)
	if err != nil {
		return 0, err
	}
	if len(dest) < saltSize+len(src)+aead.Overhead() {
		return 0, io.ErrShortBuffer
	}
	b := aead.Seal(dest[saltSize:saltSize], _zerononce[:aead.NonceSize()], src, nil)
	return saltSize + len(b), nil
}

func (c *Cipher) Decrypt(dest, src []byte) (int, error) {
	saltSize := c.SaltSize()
	if len(src) < saltSize {
		return 0, shadowsocks.ErrInvalidPacket
	}
	salt := src[:saltSize]
	aead, err := c.newDecrypt(salt)
	if err != nil {
		return 0, err
	}
	head := len(src) - (saltSize + aead.Overhead())
	if head < 0 {
		return 0, shadowsocks.ErrInvalidPacket
	}
	if head >= len(dest) {
		return 0, io.ErrShortBuffer
	}
	b, err := aead.Open(dest[:0], _zerononce[:aead.NonceSize()], src[saltSize:], nil)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", shadowsocks.ErrInvalidPacket, err)
	}
	return len(b), nil
}

// payloadSizeMask is the maximum size of payload in bytes.
const payloadSizeMask = 0x3FFF // 16*1024 - 1

type closeWriter interface {
	CloseWrite() error
}

type cipherConn struct {
	net.Conn
	cipher *Cipher
	r      *cipherReader
	w      *cipherWriter
}

func (c *cipherConn) Read(b []byte) (n int, err error) {
	if c.r == nil {
		c.r, err = c.cipher.initReader(c.Conn)
		if err != nil {
			return 0, err
		}
	}
	return c.r.Read(b)
}

func (c *cipherConn) Write(b []byte) (n int, err error) {
	if c.w == nil {
		c.w, err = c.cipher.initWriter(c.Conn)
		if err != nil {
			return 0, err
		}
	}
	return c.w.Write(b)
}

// CloseWrite shuts down the writing side of the connection if it is supported.
func (c *cipherConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// maxWritePayload is the most payload written to the connection at once, as
// much as the buffer of a relay has: two whole records and the rest.
const maxWritePayload = 32 * 1024

// writeBuffers are the buffers of cipherWriter.Write, which a connection
// takes only while it writes.
var writeBuffers sync.Pool

type cipherWriter struct {
	w     io.Writer
	aead  cipher.AEAD
	nonce []byte
}

// newCipherWriter wraps an io.Writer with AEAD encryption.
func newCipherWriter(w io.Writer, aead cipher.AEAD) *cipherWriter {
	return &cipherWriter{
		w:     w,
		aead:  aead,
		nonce: make([]byte, aead.NonceSize()),
	}
}

// Write encrypts b and writes to the embedded io.Writer, several records at once.
func (w *cipherWriter) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	buf, _ := writeBuffers.Get().(*[]byte)
	if buf == nil {
		buf = new([]byte)
	}
	defer writeBuffers.Put(buf)

	n := 0
	for n < len(b) {
		end := min(n+maxWritePayload, len(b))
		out := (*buf)[:0]
		for from := n; from < end; {
			to := min(from+payloadSizeMask, end)
			out = w.seal(out, b[from:to])
			from = to
		}
		*buf = out
		if _, err := w.w.Write(out); err != nil {
			return n, err
		}
		n = end
	}
	return n, nil
}

// seal appends the record of payload to out.
func (w *cipherWriter) seal(out, payload []byte) []byte {
	overhead := w.aead.Overhead()
	out = slices.Grow(out, 2+overhead+len(payload)+overhead)
	size := out[len(out) : len(out)+2]
	binary.BigEndian.PutUint16(size, uint16(len(payload)))
	out = w.aead.Seal(out, w.nonce, size, nil)
	increment(w.nonce)
	out = w.aead.Seal(out, w.nonce, payload, nil)
	increment(w.nonce)
	return out
}

type cipherReader struct {
	r        io.Reader
	aead     cipher.AEAD
	nonce    []byte
	buf      []byte
	leftover []byte
}

// newCipherReader wraps an io.Reader with AEAD decryption.
func newCipherReader(r io.Reader, aead cipher.AEAD) *cipherReader {
	return &cipherReader{
		r:     r,
		aead:  aead,
		buf:   make([]byte, payloadSizeMask+aead.Overhead()),
		nonce: make([]byte, aead.NonceSize()),
	}
}

// Read reads from the embedded io.Reader, decrypts and writes to b.
func (r *cipherReader) Read(b []byte) (int, error) {
	// copy decrypted bytes (if any) from previous record first
	if len(r.leftover) > 0 {
		n := copy(b, r.leftover)
		r.leftover = r.leftover[n:]
		return n, nil
	}

	overhead := r.aead.Overhead()
	// decrypt payload size
	buf := r.buf[:2+overhead]
	_, err := io.ReadFull(r.r, buf)
	if err != nil {
		return 0, err
	}

	_, err = r.aead.Open(buf[:0], r.nonce, buf, nil)
	increment(r.nonce)
	if err != nil {
		return 0, err
	}

	size := int(binary.BigEndian.Uint16(buf[:2]) & payloadSizeMask)

	// decrypt payload
	buf = r.buf[:size+overhead]
	_, err = io.ReadFull(r.r, buf)
	if err != nil {
		return 0, err
	}

	_, err = r.aead.Open(buf[:0], r.nonce, buf, nil)
	increment(r.nonce)
	if err != nil {
		return 0, err
	}

	m := copy(b, r.buf[:size])
	if m < size { // insufficient len(b), keep leftover for next read
		r.leftover = r.buf[m:size]
	}
	return m, err
}

// increment little-endian encoded unsigned integer b. Wrap around on overflow.
func increment(b []byte) {
	for i := range b {
		b[i]++
		if b[i] != 0 {
			return
		}
	}
}
