package hysteria

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func sessionFixture(t *testing.T, ctx context.Context, receive internet.ConnHandler) (*account.Validator, func(string) *client) {
	t.Helper()
	v := account.NewValidator(ctx)
	for _, email := range []string{"target", "sibling"} {
		if err := v.Add(&protocol.MemoryUser{Email: email, Account: &account.MemoryAccount{Auth: email}}); err != nil {
			t.Fatal(err)
		}
	}

	ct, hash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	leaf := tls.ParseCertificate(ct)
	leaf.OneTimeLoading = true
	security := &tls.Config{Certificate: []*tls.Certificate{leaf}}
	peer := &tls.Config{PinnedPeerCertSha256: [][]byte{hash[:]}}
	params := &internet.QuicParams{Congestion: "reno", DisableChromeParrot: true}
	listener, err := Listen(ContextWithValidator(ctx, v), net.LocalHostIP, 0, &internet.MemoryStreamConfig{
		ProtocolSettings: NewConfig(), SecuritySettings: security, QuicParams: params,
	}, receive)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	dial := func(auth string) *client {
		t.Helper()
		c := &client{
			lock: make(chan struct{}, 1), dest: net.DestinationFromAddr(listener.Addr()), config: &Config{Auth: auth},
			tlsConfig: peer.GetTLSConfig(), quicParams: params,
		}
		if err := c.dial(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.close)
		return c
	}
	return v, dial
}

func TestRevocationClosesOnlyAttachedQUIC(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	received := make(chan *protocol.MemoryUser, 1)
	v, dial := sessionFixture(t, ctx, func(ctx context.Context, conn stat.Connection) {
		go conn.Close()
		received <- UserFromContext(ctx)
	})
	target, sibling := dial("target"), dial("sibling")
	if err := v.DelByEmail("target"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-target.conn.Context().Done():
	case <-ctx.Done():
		t.Fatal("revocation left the authenticated QUIC connection open")
	}
	if err := sibling.conn.SendDatagram([]byte{0, 0, 0, 1, 42}); err != nil {
		t.Fatal(err)
	}
	select {
	case user := <-received:
		if user == nil || user.Email != "sibling" || !user.Account.(*account.MemoryAccount).IsCurrent() {
			t.Fatal("lost the unrelated UDP session's account")
		}
	case <-ctx.Done():
		t.Fatal("unrelated connection stopped delivering datagrams")
	}
}

func TestCloseCapturedSession(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			incoming := make(chan stat.Connection, 8)
			_, dial := sessionFixture(t, ctx, func(_ context.Context, c stat.Connection) {
				select {
				case incoming <- c:
				case <-ctx.Done():
				}
			})
			next := func() stat.Connection {
				t.Helper()
				select {
				case c := <-incoming:
					return c
				case <-ctx.Done():
					t.Fatal("missing server stream")
					return nil
				}
			}
			udp := func(c *client, id byte) stat.Connection {
				t.Helper()
				if err := c.conn.SendDatagram([]byte{0, 0, 0, id, 42}); err != nil {
					t.Fatal(err)
				}
				return next()
			}
			selected, other := dial("target"), dial("target")
			if err := udp(selected, 1).Close(); err != nil {
				t.Fatal(err)
			}
			// Regular per-stream shutdown must preserve the QUIC transport.
			var captured stat.Connection
			if network == "tcp" {
				stream, err := selected.tcp(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = stream.Write([]byte("data")); err != nil {
					t.Fatal(err)
				}
				captured = next()
			} else {
				captured = udp(selected, 2)
			}
			_ = udp(selected, 3)
			if err := CloseServerSession(captured); err != nil {
				t.Fatal(err)
			}
			select {
			case <-selected.conn.Context().Done():
			case <-ctx.Done():
				t.Fatal("captured peer still active")
			}
			fresh := dial("target")
			if err := CloseServerSession(captured); err != nil {
				t.Fatal(err)
			}
			for _, c := range []*client{other, fresh} {
				if err := udp(c, 4).Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestCloseServerSessionRequiresInbound(t *testing.T) {
	for _, c := range []net.Conn{nil, (*interConn)(nil), (*InterConn)(nil), &interConn{client: true}, &InterConn{}} {
		if CloseServerSession(c) == nil {
			t.Fatal("accepted a connection without an inbound peer")
		}
	}
}
