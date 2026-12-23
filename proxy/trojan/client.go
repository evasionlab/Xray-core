package trojan

import (
	"context"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Client is a inbound handler for trojan protocol
type Client struct {
	parent        *proxyman.Handler
	server        *protocol.ServerSpec
	policyManager *policy.Instance
	multiplex     *multiplex.Client
	stopMultiplex context.CancelFunc
}

// NewClient create a new trojan client.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	instance := runtime.MustFromContext(ctx)
	if config.Server == nil {
		return nil, errors.New(`no target server found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	client := &Client{
		parent:        proxyman.FromContext(ctx),
		server:        server,
		policyManager: instance.Policy,
	}
	if config.Multiplex != nil {
		poolCtx, stop := context.WithCancel(ctx)
		client.stopMultiplex = stop
		client.multiplex = multiplex.NewClient(poolCtx, config.Multiplex, "", client.openMultiplex)
	}
	return client, nil
}

func (c *Client) Close() error {
	if c.stopMultiplex != nil {
		c.stopMultiplex()
	}
	return nil
}

func (c *Client) dial(ctx context.Context) (stat.Connection, error) {
	var conn stat.Connection

	err := retry.ExponentialBackoff(5, 100).On(func() error {
		rawConn, err := c.parent.Transport.Dial(ctx, c.server.Destination)
		if err != nil {
			return err
		}

		session.SetOutboundEgressSourceFromAddr(session.OutboundsFromContext(ctx), rawConn.LocalAddr())
		conn = c.parent.WrapStatConn(rawConn)
		return nil
	})
	if err != nil {
		return nil, errors.New("failed to find an available destination").Base(err)
	}
	return conn, nil
}

// Previous Xray versions carried multiplex frames inside a normal Trojan TCP
// request to this reserved destination. Reuse the native multiplex pool and
// framing while preserving that on-wire contract with existing peers.
var legacyMuxTarget = net.TCPDestination(net.DomainAddress("v1.mux.cool"), 9527)

func (c *Client) openMultiplex(ctx context.Context) (context.Context, *buf.Link, error) {
	ob := &session.Outbound{Target: c.server.Destination, Name: "trojan", CanSpliceCopy: 3}
	c.parent.SetOutboundGateway(ctx, ob)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
	user := c.server.User
	account, ok := user.Account.(*MemoryAccount)
	if !ok {
		return nil, nil, errors.New("user account is not valid")
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	timer := signal.CancelAfterInactivity(ctx, cancel, c.policyManager.ForLevel(user.Level).Timeouts.ConnectionIdle)
	writer := &ConnWriter{Writer: conn, Target: legacyMuxTarget, Account: account}
	if err := writer.writeHeader(); err != nil {
		timer.SetTimeout(0)
		return nil, nil, err
	}
	link, err := multiplex.OpenLink(ctx, cancel, writer, timer, func() (buf.Reader, error) {
		return buf.NewReader(conn), nil
	})
	return ctx, link, err
}

// Process implements OutboundHandler.Process().
func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	if handled, err := c.multiplex.Dispatch(ctx, link); handled {
		return err
	}
	ob.Name = "trojan"
	ob.CanSpliceCopy = 3
	destination := ob.Target
	network := destination.Network

	server := c.server
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	errors.LogInfo(ctx, "tunneling request to ", destination, " via ", server.Destination.NetAddr())

	defer conn.Close()

	user := server.User
	account, ok := user.Account.(*MemoryAccount)
	if !ok {
		return errors.New("user account is not valid")
	}

	sessionPolicy := c.policyManager.ForLevel(user.Level)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	postRequest := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)

		bufferWriter := buf.NewBufferedWriter(buf.NewWriter(conn))

		connWriter := &ConnWriter{
			Writer:  bufferWriter,
			Target:  destination,
			Account: account,
		}

		var bodyWriter buf.Writer
		if destination.Network == net.Network_UDP {
			bodyWriter = &PacketWriter{Writer: connWriter, Target: destination}
		} else {
			bodyWriter = connWriter
		}

		// write some request payload to buffer
		if err = buf.CopyOnceTimeout(link.Reader, bodyWriter, time.Millisecond*100); err != nil && err != buf.ErrNotTimeoutReader && err != buf.ErrReadTimeout {
			return errors.New("failed to write A request payload").Base(err)
		}

		// Flush; bufferWriter.WriteMultiBuffer now is bufferWriter.writer.WriteMultiBuffer
		if err = bufferWriter.SetBuffered(false); err != nil {
			return errors.New("failed to flush payload").Base(err)
		}

		// Send header if not sent yet
		if _, err = connWriter.Write([]byte{}); err != nil {
			return err
		}

		if err = buf.Copy(link.Reader, bodyWriter, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transfer request payload").Base(err)
		}

		return nil
	}

	getResponse := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)

		var reader buf.Reader
		if network == net.Network_UDP {
			reader = &PacketReader{
				Reader: conn,
			}
		} else {
			reader = buf.NewReader(conn)
		}
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}

	responseDoneAndCloseWriter := task.OnSuccess(getResponse, task.Close(link.Writer))
	if err := task.Run(ctx, postRequest, responseDoneAndCloseWriter); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}
