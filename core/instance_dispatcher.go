package core

import (
	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
)

// InstanceDispatcher uses the same initialization and lifetime as the native dispatcher.
type InstanceDispatcher interface {
	routing.Dispatcher
	common.Runnable
	Init(outbound.Manager, *router.Router, *policy.Instance, *stats.Instance, dns.FakeDNSEngine)
}
