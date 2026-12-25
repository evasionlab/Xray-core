package multiplex

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/udpdiag"
)

// XUDPOwner optionally binds persistent routes to an authenticated scope.
// Return an immutable comparable key, nil for a carrier-local flow, or an
// error to deny admission. Dispatchers without this hook retain native XUDP.
type XUDPOwner interface {
	XUDPRouteOwner(context.Context) (any, error)
}

// XUDPRebinder is an optional capability on a comparable route owner key.
// RebindXUDP runs before takeover and payload admission, with the manager
// flow and incoming carrier locked. The reader is an identity only. Implementations must not
// perform I/O, touch the flow, or acquire locks held while calling into mux.
type XUDPRebinder interface {
	RebindXUDP(context.Context, buf.Reader) error
}

type xudpOwnerKey struct{}

func WithXUDPOwner(ctx context.Context, policy XUDPOwner) context.Context {
	return context.WithValue(ctx, xudpOwnerKey{}, policy)
}

// inboundFlow owns native route input and persistent binding state. Its response
// packet response mailbox retains native bytes until the physical sender claims them.
// Locks nest association map -> flow -> one carrier; I/O is outside them.
type inboundFlow struct {
	access sync.Mutex

	requestWake, responseWake sync.Cond
	request, response         buf.MultiBuffer
	requestErr, responseErr   error
	uplinkCounter             stats.Counter
	uplinkPending             int64
	uplinkBound               bool
	limit                     int32
	binding                   *Session
	telemetry                 *xudpTelemetry
	dispatchCounter           *atomic.Uint64
	GlobalID                  [8]byte
	owner                     any // immutable, compared before touching the previous binding
	cancelRoute               context.CancelFunc
	Expire                    time.Time
}

// XUDPRouteOwned distinguishes guarded routes from ordinary mux and unguarded XUDP.
func (x *inboundFlow) XUDPRouteOwned() bool { return x.owner != nil }

func newInboundFlow(ctx context.Context, id [8]byte) *inboundFlow {
	x := &inboundFlow{limit: policy.BufferPolicyFromContext(ctx).PerConnection, GlobalID: id}
	x.requestWake.L, x.responseWake.L = &x.access, &x.access
	return x
}

// SetUplinkCounter binds attempted-input accounting once, including disabled stats.
func (x *inboundFlow) SetUplinkCounter(counter stats.Counter) {
	x.access.Lock()
	if x.uplinkBound {
		x.access.Unlock()
		return
	}
	x.uplinkCounter, x.uplinkBound = counter, true
	x.countDispatchLocked()
	pending := x.uplinkPending
	x.uplinkPending = 0
	x.access.Unlock()
	if counter != nil && pending != 0 {
		counter.Add(pending)
	}
}

func (x *inboundFlow) ReadMultiBuffer() (buf.MultiBuffer, error) {
	x.access.Lock()
	defer x.access.Unlock()
	return x.readLocked(nil)
}

func (x *inboundFlow) ReadMultiBufferTimeout(duration time.Duration) (buf.MultiBuffer, error) {
	x.access.Lock()
	defer x.access.Unlock()
	if len(x.request) > 0 || x.requestErr != nil {
		return x.readLocked(nil)
	}
	timedOut := false
	timer := time.AfterFunc(duration, func() {
		x.access.Lock()
		timedOut = true
		x.requestWake.Broadcast()
		x.access.Unlock()
	})
	defer timer.Stop()
	return x.readLocked(&timedOut)
}

// readLocked has no timeout closure or escaping flag on ordinary native reads.
func (x *inboundFlow) readLocked(timedOut *bool) (buf.MultiBuffer, error) {
	for len(x.request) == 0 && x.requestErr == nil && (timedOut == nil || !*timedOut) {
		x.requestWake.Wait()
	}
	if len(x.request) > 0 {
		data := x.request
		x.request = nil
		x.requestWake.Broadcast()
		return data, nil
	}
	if x.requestErr != nil {
		return nil, x.requestErr
	}
	return nil, buf.ErrReadTimeout
}

// accept leaves rejected data with the parser so a failed retained route can
// restart with the very same first packet and destination.
func (x *inboundFlow) accept(data buf.MultiBuffer, binding *Session) error {
	x.access.Lock()
	if !x.uplinkBound {
		x.uplinkPending += int64(data.Len())
	} else if counter := x.uplinkCounter; counter != nil {
		x.access.Unlock()
		counter.Add(int64(data.Len()))
		x.access.Lock()
	}
	defer x.access.Unlock()
	for {
		if x.requestErr != nil || x.binding != binding || binding.parent.Closed() {
			return io.ErrClosedPipe
		}
		if x.limit < 0 || x.request.Len() <= x.limit {
			if len(x.request) == 0 {
				x.request = data
			} else {
				x.request, _ = buf.MergeMulti(x.request, data)
			}
			x.requestWake.Broadcast()
			return nil
		}
		x.requestWake.Wait()
	}
}

// Interrupt is native request abort. Ordinary wire EOF instead seals this
// input in Session.close, preserving payload already accepted from the parser.
func (x *inboundFlow) Interrupt() {
	x.access.Lock()
	x.requestErr = io.ErrClosedPipe
	x.request = buf.ReleaseMulti(x.request)
	x.requestWake.Broadcast()
	x.access.Unlock()
	// A fenced owner must not block a later epoch until the idle sweep.
	if x.cancelRoute != nil {
		x.cancelRoute()
		XUDPManager.Lock()
		if XUDPManager.Map[x.GlobalID] == x {
			delete(XUDPManager.Map, x.GlobalID)
		}
		XUDPManager.Unlock()
	}
}

type flowOutput struct{ *inboundFlow }

func (w *flowOutput) Interrupt()   { w.finish(true) }
func (w *flowOutput) Close() error { w.finish(false); return nil }
func (x *inboundFlow) finish(abort bool) {
	x.access.Lock()
	if abort {
		x.responseErr = io.ErrClosedPipe
		x.response = buf.ReleaseMulti(x.response)
	} else if x.responseErr == nil {
		x.responseErr = io.EOF
	}
	if s := x.binding; s != nil {
		c := s.parent
		c.Lock()
		if abort && s.phase == outputOpen {
			s.closeLocked(x, true, true, "response_end")
		} else {
			c.scheduleLocked(s)
		}
		c.Unlock()
	}
	x.responseWake.Broadcast()
	x.access.Unlock()
}

func (x *inboundFlow) expire() {
	if x.cancelRoute != nil {
		x.cancelRoute()
	}
	x.access.Lock()
	if x.requestErr == nil {
		x.requestErr = io.EOF
		x.requestWake.Broadcast()
	}
	x.access.Unlock()
	x.finish(true)
}

// WriteMultiBuffer admits the whole raw offer under the original soft policy.
// Response-capacity waiters are separate from request readers.
func (w *flowOutput) WriteMultiBuffer(data buf.MultiBuffer) error {
	x := w.inboundFlow
	x.access.Lock()
	// Only observe a writer already facing a full queue. Preserve the
	// original lock and condition wait. The final sample runs after unlock.
	if x.telemetry != nil && x.responseErr == nil && x.limit >= 0 && x.response.Len() > x.limit {
		if finish := x.telemetry.trace.BeginWait(); finish != nil {
			defer finish()
		}
	}
	defer x.access.Unlock()
	for x.responseErr == nil && x.limit >= 0 && x.response.Len() > x.limit {
		x.responseWake.Wait()
	}
	if x.responseErr != nil {
		buf.ReleaseMulti(data)
		return io.ErrClosedPipe
	}
	if data.IsEmpty() {
		buf.ReleaseMulti(data)
		return nil
	}
	if len(x.response) == 0 {
		x.response = data
	} else {
		x.response, _ = buf.MergeMulti(x.response, data)
	}
	if s := x.binding; s != nil {
		s.parent.Lock()
		s.parent.scheduleLocked(s)
		s.parent.Unlock()
	}
	return nil
}

// packetReady is checked with the flow and carrier locked.
func (s *Session) packetReady() bool {
	x := s.flow
	return x != nil && x.binding == s &&
		(s.phase == outputOpen && (len(x.response) != 0 || x.responseErr != nil) ||
			s.phase == outputStarting && x.requestErr == nil && len(x.response) != 0)
}

// One gated actor claims packet data or retires one exact terminal identity.
// It returns custody only; the sender encodes after both logical locks release.
func (c *carrier) responseTurn(id uint16, s *Session) (buf.MultiBuffer, bool) {
	if s != nil && s.flow != nil {
		s.flow.access.Lock()
		defer s.flow.access.Unlock()
	}
	c.Lock()
	defer c.Unlock()
	if c.Closed() {
		return nil, false
	}
	if s == nil {
		return nil, c.invalidateUnknownLocked(id)
	}
	if c.sessions[id] != s {
		return nil, false
	}
	x := s.flow
	ready := s.packetReady()
	if ready && len(x.response) == 0 {
		s.closeLocked(x, x.responseErr == io.ErrClosedPipe, true, "response_end")
	}
	if s.phase == outputDone {
		delete(c.ready, s.ID)
		delete(c.sessions, s.ID)
		return nil, true
	}
	if !ready {
		delete(c.ready, s.ID)
		return nil, false
	}
	n := min(4, len(x.response))
	data := x.response[:n:n]
	x.response = x.response[n:]
	if len(x.response) == 0 {
		x.response = nil
	}
	x.responseWake.Broadcast()
	// A terminal follow-up cannot run until this DATA turn completes physically.
	if !s.packetReady() {
		delete(c.ready, s.ID)
	}
	return data, false
}

func (w *ServerWorker) bindXUDP(ctx context.Context, meta *FrameMetadata, reader *buf.BufferedReader, owner any) error {
	data, err := readPacket(reader, meta.Target)
	if err != nil {
		return err
	}
	ctx = session.ContextWithTimeoutOnly(ctx, true)
	XUDPManager.Lock()
	for {
		x := XUDPManager.Map[meta.GlobalID]
		fresh := x == nil
		if fresh {
			x = newInboundFlow(ctx, meta.GlobalID)
			x.owner = owner
			x.telemetry = &xudpTelemetry{initial3478: meta.Target.Port == 3478}
			x.dispatchCounter = &xudpEvents.created
		} else if x.owner != owner {
			XUDPManager.Unlock()
			buf.ReleaseMulti(data)
			return errors.New("XUDP owner mismatch")
		}
		x.access.Lock()
		if previous := x.binding; previous != nil {
			previous.parent.Lock()
			if previous.phase == outputStarting {
				previous.parent.Unlock()
				x.access.Unlock()
				XUDPManager.Unlock()
				buf.ReleaseMulti(data)
				xudpEvents.conflict.Add(1)
				errors.LogWarningInner(ctx, errors.New("conflict"), "XUDP hit ", meta.GlobalID)
				return nil
			}
			previous.parent.Unlock()
		}
		w.Lock()
		if w.Closed() || w.sessions[meta.SessionID] != nil {
			w.Unlock()
			x.access.Unlock()
			XUDPManager.Unlock()
			buf.ReleaseMulti(data)
			return errors.New("failed to add new session")
		}
		if !fresh {
			if rebinder, ok := owner.(XUDPRebinder); ok {
				if err := rebinder.RebindXUDP(ctx, x); err != nil {
					w.Unlock()
					x.access.Unlock()
					XUDPManager.Unlock()
					buf.ReleaseMulti(data)
					return err
				}
			}
		}
		s := &Session{
			parent: w.carrier, ID: meta.SessionID, phase: outputStarting,
			target: net.Destination{Network: net.Network_UDP}, flow: x,
		}
		w.invalidateUnknownLocked(s.ID)
		w.sessions[s.ID] = s
		// Commit the incoming slot first. Release it before touching the
		// previous carrier; the flow lock still serializes both bindings.
		w.Unlock()
		if previous := x.binding; previous != nil {
			previous.parent.Lock()
			previous.closeLocked(x, true, true, "active")
			previous.parent.Unlock()
		}
		// Guarded dispatchers share a route across carriers, but not across
		// expiry or revoke. Keep that cancellation visible to the outbound.
		if fresh && owner != nil {
			ctx, x.cancelRoute = context.WithCancel(context.WithoutCancel(ctx))
			ctx = session.ContextWithTimeoutOnly(ctx, false)
		}
		XUDPManager.Map[meta.GlobalID] = x
		x.binding, x.Expire = s, time.Time{}
		x.telemetry.trace.SetDetached(false)
		detach := x.telemetry.detach
		w.Lock()
		w.scheduleLocked(s)
		w.Unlock()
		x.access.Unlock()
		XUDPManager.Unlock()
		if fresh {
			go w.dispatchFlow(udpdiag.WithTrace(ctx, &x.telemetry.trace), meta.Target, x, &flowOutput{x})
		} else {
			x.telemetry.trace.Attempt(detach)
		}
		err = x.accept(data, s)
		if !fresh {
			// A successful handoff means that the retained route accepted the
			// first datagram. Downstream reads are observed independently.
			x.telemetry.observeHandoff(detach, err)
			if err == nil {
				x.telemetry.trace.Attach(ctx)
			}
		}

		XUDPManager.Lock()
		x.access.Lock()
		w.Lock()
		live := !w.Closed() && w.sessions[s.ID] == s && x.binding == s && s.phase == outputStarting
		current := XUDPManager.Map[meta.GlobalID]
		restart := err != nil && !fresh
		retry := restart && live && (current == x || current == nil)
		admitted := live && current == x
		if restart {
			s.closeLocked(x, false, false, "")
			if retry {
				x.responseErr = io.ErrClosedPipe
				x.response = buf.ReleaseMulti(x.response)
				x.responseWake.Broadcast()
				delete(XUDPManager.Map, meta.GlobalID)
			}
		} else if admitted {
			w.count++
			if x.responseErr == nil || len(x.response) != 0 {
				s.phase = outputOpen
				w.active++
			} else {
				s.closeLocked(x, x.responseErr == io.ErrClosedPipe, true, "response_end")
			}
			w.scheduleLocked(s)
		}
		w.Unlock()
		x.access.Unlock()
		if retry {
			// Keep the manager lock until the replacement is registered.
			continue
		}
		XUDPManager.Unlock()
		if err != nil {
			buf.ReleaseMulti(data)
		}
		if restart {
			if !live {
				return nil
			}
			x.expire()
		}
		if restart || !admitted {
			s.abort("local")
			return errors.New("failed to add new session")
		}
		return nil
	}
}
