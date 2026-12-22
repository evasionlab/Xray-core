package freedom

import "io"

// TLS plaintext handshake records have a maximum payload of 2^14 bytes.
const maxTLSHandshakeRecord = 16384

// Flush forwards an incomplete first record when the request reaches EOF.
// The request copy must succeed before flushing; failed connections discard it.
func (f *FragmentWriter) Flush() error {
	pending := f.tlsPending
	f.tlsPending = nil
	f.tlsDone = true
	if len(pending) == 0 {
		return nil
	}
	_, err := f.writeFull(pending)
	return err
}

func (f *FragmentWriter) writeFull(b []byte) (int, error) {
	n, err := f.writer.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return n, err
}

// Write reassembles only the first TLS record before handing it to the
// normal fragmenter. Even its five-byte header may span multiple writes.
func (f *FragmentWriter) Write(b []byte) (int, error) {
	if f.fragment.PacketsFrom != 0 || f.fragment.PacketsTo != 1 {
		return f.writePacket(b, false)
	}
	if len(b) == 0 {
		return 0, nil
	}
	if f.tlsDone {
		return f.writer.Write(b)
	}
	previous := len(f.tlsPending)
	if f.tlsPending == nil {
		f.tlsPending = make([]byte, 0, 5)
	}
	consumed := 0
	for len(f.tlsPending) < 5 && consumed < len(b) {
		f.tlsPending = append(f.tlsPending, b[consumed])
		consumed++
		header := f.tlsPending
		if header[0] != 22 || (len(header) >= 2 && header[1] != 3) || (len(header) >= 3 && header[2] > 4) {
			break
		}
	}
	header := f.tlsPending
	valid := header[0] == 22 && (len(header) < 2 || header[1] == 3) && (len(header) < 3 || header[2] <= 4)
	recordLen := 0
	if valid && len(header) >= 5 {
		recordLen = 5 + (int(header[3])<<8 | int(header[4]))
		valid = recordLen > 5 && recordLen <= 5+maxTLSHandshakeRecord
	}
	if !valid {
		f.tlsDone = true
		pending := f.tlsPending
		f.tlsPending = nil
		n, err := f.writeFull(pending)
		if err != nil {
			return max(0, n-previous), err
		}
		if consumed == len(b) {
			return consumed, nil
		}
		n, err = f.writeFull(b[consumed:])
		return consumed + n, err
	}
	if recordLen == 0 {
		return len(b), nil
	}
	if cap(f.tlsPending) < recordLen {
		pending := make([]byte, len(f.tlsPending), recordLen)
		copy(pending, f.tlsPending)
		f.tlsPending = pending
	}
	take := min(recordLen-len(f.tlsPending), len(b)-consumed)
	f.tlsPending = append(f.tlsPending, b[consumed:consumed+take]...)
	consumed += take
	if len(f.tlsPending) < recordLen {
		return len(b), nil
	}
	f.tlsDone = true
	record := f.tlsPending
	f.tlsPending = nil
	n, err := f.writePacket(record, true)
	if err != nil {
		return min(consumed, max(0, n-previous)), err
	}
	if consumed < len(b) {
		n, err = f.writeFull(b[consumed:])
		return consumed + n, err
	}
	return len(b), nil
}
