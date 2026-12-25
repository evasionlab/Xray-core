package udpdiag

import (
	"net"
	"sync/atomic"
)

type sampleDrops func() (uint32, bool)
type pressure struct {
	source atomic.Pointer[sampleDrops]
	// Even generations are attached. A handoff can span both states.
	generation atomic.Uint64
}

func (t *Trace) TrackSocket(socket any) {
	if t == nil {
		return
	}
	t.pressure.source.Store(nil)
	c, ok := socket.(*net.UDPConn)
	if !ok || c == nil {
		return
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	read := sampleDrops(func() (uint32, bool) { return socketDrops(raw) })
	t.pressure.source.Store(&read)
}

func (t *Trace) SetDetached(detached bool) {
	if t == nil {
		return
	}
	for {
		old := t.pressure.generation.Load()
		if (old&1 != 0) == detached || t.pressure.generation.CompareAndSwap(old, old+1) {
			return
		}
	}
}

type windowCounts struct{ measured, unknown, withDrops, drops atomic.Uint64 }

var waits [3]windowCounts
var started atomic.Uint64

// BeginWait samples only full writes. RawConn.Control pins the descriptor
// during each read, never across the wait. No socket identity is exported.
func (t *Trace) BeginWait() func() {
	if t == nil {
		return nil
	}
	g := t.pressure.generation.Load()
	src := t.pressure.source.Load()
	var before uint32
	var ok bool
	if src != nil {
		before, ok = (*src)()
	}
	started.Add(1)
	return func() {
		var after uint32
		if ok {
			after, ok = (*src)()
		}
		bucket := g & 1
		if t.pressure.generation.Load() != g {
			bucket = 2
		}
		w := &waits[bucket]
		if !ok || src != t.pressure.source.Load() {
			w.unknown.Add(1)
			return
		}
		w.measured.Add(1)
		if n := after - before; n != 0 {
			w.withDrops.Add(1)
			w.drops.Add(uint64(n))
		}
	}
}

func AddWaitEvents(dst map[string]uint64) {
	dst["response_pressure_started"] = started.Load()
	for i, label := range []string{"bound", "detached", "transition"} {
		w := &waits[i]
		prefix := "response_pressure_" + label + "_"
		dst[prefix+"measured"] = w.measured.Load()
		dst[prefix+"unknown"] = w.unknown.Load()
		dst[prefix+"with_drops"] = w.withDrops.Load()
		dst[prefix+"socket_drops"] = w.drops.Load()
	}
}
