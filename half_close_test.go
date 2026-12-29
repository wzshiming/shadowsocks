package shadowsocks_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/shadowsocks"
)

type closeWriter interface {
	CloseWrite() error
}

// TestHalfClose checks for every cipher that a client that is done sending
// still gets the reply of a target that answers only then.
func TestHalfClose(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				request, err := io.ReadAll(conn)
				if err == nil {
					conn.Write([]byte("got:" + string(request)))
				}
			}()
		}
	}()

	for _, c := range list {
		t.Run(c, func(t *testing.T) {
			s, err := shadowsocks.NewSimpleServer("ss://" + c + "@127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			d, err := shadowsocks.NewDialer(s.ProxyURL())
			if err != nil {
				t.Fatal(err)
			}
			// Without a request the half-close is the first the client sends.
			for _, request := range []string{"request", ""} {
				conn, err := d.Dial("tcp", target.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				if request != "" {
					if _, err := conn.Write([]byte(request)); err != nil {
						t.Fatal(err)
					}
				}
				cw, ok := conn.(closeWriter)
				if !ok {
					t.Fatalf("%T has no CloseWrite", conn)
				}
				if err := cw.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if got, err := io.ReadAll(conn); err != nil || string(got) != "got:"+request {
					t.Fatalf("read %q, %v after the half-close, want %q", got, err, "got:"+request)
				}
			}
		})
	}
}

// TestHalfCloseFromTarget checks for every cipher that a target that is done
// sending still gets what the client sends after that.
func TestHalfCloseFromTarget(t *testing.T) {
	for _, c := range list {
		t.Run(c, func(t *testing.T) {
			target, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			got := make(chan string, 1)
			go func() {
				conn, err := target.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				conn.Read(make([]byte, 1))
				conn.Write([]byte("bye"))
				conn.(*net.TCPConn).CloseWrite()
				rest, _ := io.ReadAll(conn)
				got <- string(rest)
			}()

			s, err := shadowsocks.NewSimpleServer("ss://" + c + "@127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			d, err := shadowsocks.NewDialer(s.ProxyURL())
			if err != nil {
				t.Fatal(err)
			}
			conn, err := d.Dial("tcp", target.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write([]byte("1")); err != nil {
				t.Fatal(err)
			}
			if reply, err := io.ReadAll(conn); err != nil || string(reply) != "bye" {
				t.Fatalf("read %q, %v, want bye", reply, err)
			}
			if _, err := conn.Write([]byte("late")); err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if rest := <-got; rest != "late" {
				t.Fatalf("the target read %q after its half-close, want late", rest)
			}
		})
	}
}
