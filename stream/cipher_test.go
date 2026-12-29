package stream

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"testing/iotest"
)

// bufferConn is a net.Conn that writes to a buffer and reads from it.
type bufferConn struct {
	net.Conn
	r io.Reader
	w io.Writer
}

func (c bufferConn) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c bufferConn) Write(b []byte) (int, error) { return c.w.Write(b) }

func TestCipherConn(t *testing.T) {
	ctr := func(key, iv []byte) (cipher.Stream, error) {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewCTR(block, iv), nil
	}
	c := &Cipher{Rand: rand.Reader, Key: make([]byte, 16), IvLen: aes.BlockSize, NewEncrypt: ctr, NewDecrypt: ctr}

	var wire bytes.Buffer
	// The last bytes come along with the EOF.
	conn := &cipherConn{Conn: bufferConn{r: iotest.DataErrReader(&wire), w: &wire}, cipher: c}
	var want []byte
	for _, size := range []int{1, 100, writeBufferSize, 3*writeBufferSize + 5} {
		payload := bytes.Repeat([]byte("p"), size)
		if n, err := conn.Write(payload); n != size || err != nil {
			t.Fatalf("Write of %d bytes = %d, %v", size, n, err)
		}
		if !bytes.Equal(payload, bytes.Repeat([]byte("p"), size)) {
			t.Errorf("Write of %d bytes changed them", size)
		}
		want = append(want, payload...)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("read %d other bytes than the %d written", len(got), len(want))
	}
}
