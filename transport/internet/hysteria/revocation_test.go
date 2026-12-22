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

func TestRevocationClosesOnlyAttachedQUIC(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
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
	received := make(chan *protocol.MemoryUser, 1)
	listener, err := Listen(ContextWithValidator(ctx, v), net.LocalHostIP, 0, &internet.MemoryStreamConfig{
		ProtocolSettings: NewConfig(), SecuritySettings: security, QuicParams: params,
	}, func(ctx context.Context, conn stat.Connection) {
		go conn.Close()
		received <- UserFromContext(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dial := func(auth string) *client {
		t.Helper()
		c := &client{
			dest: net.DestinationFromAddr(listener.Addr()), config: &Config{Auth: auth},
			tlsConfig: peer.GetTLSConfig(), quicParams: params,
		}
		if err := c.dial(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.close)
		return c
	}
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
