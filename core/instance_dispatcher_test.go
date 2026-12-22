package core_test

import (
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
)

type lifecycleDispatcher struct {
	dispatcher.DefaultDispatcher
	starts, closes int
}

func (d *lifecycleDispatcher) Start() error {
	d.starts++
	return d.DefaultDispatcher.Start()
}

func (d *lifecycleDispatcher) Close() error {
	d.closes++
	return d.DefaultDispatcher.Close()
}

func TestInstanceDispatcherIsolation(t *testing.T) {
	cfg := &core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{})}}
	custom := new(lifecycleDispatcher)
	owner, err := core.NewWithDispatcher(t.Context(), cfg, custom)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	native, err := core.NewWithContext(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer native.Close()
	if owner.Dispatcher != custom {
		t.Fatal("lost custom dispatcher")
	}
	if _, ok := native.Dispatcher.(*dispatcher.DefaultDispatcher); !ok {
		t.Fatalf("native instance inherited %T", native.Dispatcher)
	}
	if err := owner.Start(); err != nil {
		t.Fatal(err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if custom.starts != 1 || custom.closes != 1 {
		t.Fatalf("start/close %d/%d", custom.starts, custom.closes)
	}
	if bad, err := core.NewWithDispatcher(t.Context(), &core.Config{}, new(lifecycleDispatcher)); err == nil {
		bad.Close()
		t.Fatal("silently ignored a dispatcher on an incompatible config")
	}
}
