package aead

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"io"
	"testing"
)

type writeCounter struct {
	bytes.Buffer
	writes int
}

func (w *writeCounter) Write(b []byte) (int, error) {
	w.writes++
	return w.Buffer.Write(b)
}

func TestCipherWriterWritesRecordsAtOnce(t *testing.T) {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	var conn writeCounter
	w := newCipherWriter(&conn, gcm)
	var want []byte
	for _, tt := range []struct{ size, writes int }{
		{0, 0}, {1, 1}, {payloadSizeMask, 1}, {payloadSizeMask + 1, 1}, {32 * 1024, 1}, {32*1024 + 1, 2}, {100_000, 4},
	} {
		payload := make([]byte, tt.size)
		for i := range payload {
			payload[i] = byte(i * 7)
		}
		plain := bytes.Clone(payload)
		conn.writes = 0
		if n, err := w.Write(payload); n != tt.size || err != nil {
			t.Fatalf("Write of %d bytes = %d, %v", tt.size, n, err)
		}
		if conn.writes != tt.writes {
			t.Errorf("%d bytes took %d writes, want %d", tt.size, conn.writes, tt.writes)
		}
		if !bytes.Equal(payload, plain) {
			t.Errorf("Write of %d bytes changed them", tt.size)
		}
		want = append(want, plain...)
	}
	got, err := io.ReadAll(newCipherReader(&conn.Buffer, gcm))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("read other bytes than were written")
	}
}
