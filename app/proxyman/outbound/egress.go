package outbound

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type egressDialer struct{ internet.Dialer }

func (d egressDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	conn, err := d.Dialer.Dial(ctx, dest)
	if err == nil && conn != nil {
		session.SetOutboundEgressSourceFromAddr(session.OutboundsFromContext(ctx), conn.LocalAddr())
	}
	return conn, err
}
func (d egressDialer) Close() error { return common.Close(d.Dialer) }
