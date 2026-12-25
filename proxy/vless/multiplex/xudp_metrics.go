package multiplex

import (
	"errors"
	"io"
	"maps"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/udpdiag"
)

var xudpEvents struct {
	created, reused, writeFailed, conflict, expired, noID atomic.Uint64
}

// Native dispatchers bind the uplink counter at admission, even with stats off.
// Other dispatchers signal success on return. A rejected route counts neither.
func (x *inboundFlow) countDispatchLocked() {
	if x.dispatchCounter != nil {
		x.dispatchCounter.Add(1)
		x.dispatchCounter = nil
	}
}

// XUDPEvents snapshots process totals for UDP mux sessions. Events can
// overlap: a failed handoff can be followed by a fresh dispatch.
func XUDPEvents() map[string]uint64 {
	out := map[string]uint64{
		"dispatched":   xudpEvents.created.Load(),
		"reused":       xudpEvents.reused.Load(),
		"reuse_failed": xudpEvents.writeFailed.Load(),
		"conflict":     xudpEvents.conflict.Load(),
		"no_id":        xudpEvents.noID.Load(),
		"expired":      xudpEvents.expired.Load(),
	}
	udpdiag.AddWaitEvents(out)
	return out
}

// Handoff buckets are separate marginal counts, not a Cartesian product.
// The initial group describes the old link and may differ from the new target.
type Handoff struct {
	Group, Result, Dimension, Value string
}

var handoffs = struct {
	sync.Mutex
	values map[Handoff]uint64
}{values: make(map[Handoff]uint64)}

func XUDPHandoffs() map[Handoff]uint64 {
	handoffs.Lock()
	defer handoffs.Unlock()
	return maps.Clone(handoffs.values)
}

// Only identified UDP flows carry relay diagnostics. The trace and initial
// target group belong to the retained route, detach is guarded by flow.access.
type xudpTelemetry struct {
	trace       udpdiag.Trace
	initial3478 bool
	detach      string
}

func (x *xudpTelemetry) observeHandoff(detach string, err error) {
	if err == nil {
		xudpEvents.reused.Add(1)
	} else {
		xudpEvents.writeFailed.Add(1)
	}
	result := "ok"
	if errors.Is(err, io.ErrClosedPipe) {
		result = "closed_pipe"
	} else if err != nil {
		result = "other_error"
	}
	x.trace.Accepted(result)
	group := "other"
	if x.initial3478 {
		group = "3478"
	}
	age, relay := x.trace.Age(), x.trace.Result()
	handoffs.Lock()
	defer handoffs.Unlock()
	handoffs.values[Handoff{group, result, "detach", detach}]++
	handoffs.values[Handoff{group, result, "relay", relay}]++
	handoffs.values[Handoff{group, result, "activity", age}]++
}
