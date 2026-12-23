package errors

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
)

func TestCombinedStartupErrorPreservesCause(t *testing.T) {
	err := Combine(Combine(New("listen").Base(fmt.Errorf("bind: %w", syscall.EADDRINUSE))), nil)
	if !errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EACCES) {
		t.Fatalf("unexpected startup error chain: %v", err)
	}
}
