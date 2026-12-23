package inbound

import (
	"context"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
)

// muxParent admits the authenticated transport once. Logical streams use
// the installed dispatcher directly, just as in the native VLESS path.
type muxParent struct{ routing.Dispatcher }

func (m muxParent) DispatchLink(ctx context.Context, _ net.Destination, link *buf.Link) error {
	if policy, ok := m.Dispatcher.(multiplex.XUDPOwner); ok {
		ctx = multiplex.WithXUDPOwner(ctx, policy)
	}
	worker := multiplex.NewServerWorker(ctx, m.Dispatcher.DispatchLink, link)
	<-worker.WaitClosed()
	return nil
}
