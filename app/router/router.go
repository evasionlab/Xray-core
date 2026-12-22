package router

import (
	"context"
	"maps"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"google.golang.org/protobuf/proto"
)

// Router selects an outbound handler for a request. Its zero value disables routing rules.
type Router struct {
	domainStrategy Config_DomainStrategy
	rules          atomic.Pointer[[]*Rule]
	script         *scriptEngine
	balancers      atomic.Pointer[map[string]*Balancer]
	dns            dns.Client

	ctx      context.Context
	ohm      outbound.Manager
	observer observatory.Observatory
	mu       sync.Mutex
	// Last successful full replacement, never caller-owned mutable config.
	lastConfig *Config
}

// Route is an implementation of routing.Route.
type Route struct {
	routing.Context
	outboundGroupTags []string
	outboundTag       string
	ruleTag           string
}

// Init initializes the Router.
func (r *Router) Init(ctx context.Context, config *Config, d dns.Client, ohm outbound.Manager, observer observatory.Observatory) error {
	r.domainStrategy = config.DomainStrategy
	r.dns = d
	r.ctx = ctx
	r.ohm = ohm
	r.observer = observer

	if config.Script != "" {
		script, err := newScriptEngine(config.Script)
		if err != nil {
			return errors.New("failed to prepare routing script").Base(err)
		}
		r.script = script
	}

	r.rules.Store(new([]*Rule))
	r.balancers.Store(&map[string]*Balancer{})
	return r.ReloadRules(config, false)
}

func (r *Router) PickRoute(ctx routing.Context) (routing.Route, error) {
	if r.rules.Load() == nil {
		return nil, common.ErrNoClue
	}
	if r.script != nil {
		return r.script.pickRoute(ctx)
	}

	originalCtx := ctx
	rule, ctx, err := r.pickRouteInternal(ctx)
	if err != nil {
		return nil, err
	}
	tag, err := rule.GetTag()
	if err != nil {
		return nil, err
	}
	if rule.Webhook != nil {
		rule.Webhook.Fire(originalCtx, tag)
	}
	return &Route{Context: ctx, outboundTag: tag, ruleTag: rule.RuleTag}, nil
}

func (r *Router) AddRule(config *serial.TypedMessage, shouldAppend bool) error {
	if r.rules.Load() == nil {
		return common.ErrNoClue
	}
	inst, err := config.GetInstance()
	if err != nil {
		return err
	}
	if c, ok := inst.(*Config); ok {
		return r.ReloadRules(c, shouldAppend)
	}
	return errors.New("AddRule: config type error")
}

func (r *Router) ReloadRules(config *Config, shouldAppend bool) error {
	if r.rules.Load() == nil {
		return common.ErrNoClue
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	oldRules := *r.rules.Load()
	oldBalancers := *r.balancers.Load()
	preserveAsyncState := !shouldAppend && r.lastConfig != nil && proto.Equal(r.lastConfig, config)

	var newRules []*Rule
	newBalancers := make(map[string]*Balancer)
	existTags := make(map[string]bool, len(oldRules)+len(config.Rule))
	if shouldAppend {
		newRules = append(newRules, oldRules...)
		maps.Copy(newBalancers, oldBalancers)
		for _, rule := range oldRules {
			existTags[rule.RuleTag] = true
		}
	}
	inheritedCount := len(newRules)
	committed := false
	defer func() {
		if !committed {
			closeWebhooks(newRules[inheritedCount:])
		}
	}()

	for _, rule := range config.BalancingRule {
		if _, found := newBalancers[rule.Tag]; found {
			return errors.New("duplicate balancer tag")
		}
		balancer, err := rule.Build(r.ctx, r.ohm, r.observer)
		if err != nil {
			return err
		}
		newBalancers[rule.Tag] = balancer
	}

	for index, rule := range config.Rule {
		if path := rule.GetAsyncDnsRoute().GetSnapshotPath(); path != "" {
			for _, existing := range newRules {
				if matcher := asyncDNSCondition(existing.Condition); matcher != nil && matcher.snapshot != nil && matcher.snapshot.path == path {
					return errors.New("async DNS snapshot path must be unique per matcher")
				}
			}
		}
		cond, err := rule.BuildCondition()
		if err != nil {
			return err
		}
		rr := &Rule{
			Condition: cond,
			Tag:       rule.GetTag(),
			RuleTag:   rule.GetRuleTag(),
		}
		// Track newly owned resources immediately so a later validation failure
		// closes workers without touching the previous serving rule set.
		newRules = append(newRules, rr)
		if rr.RuleTag != "" && existTags[rr.RuleTag] {
			return errors.New("duplicate ruleTag ", rr.RuleTag)
		}
		existTags[rr.RuleTag] = true
		if wh := rule.GetWebhook(); wh != nil {
			notifier, err := NewWebhookNotifier(r.ctx, wh)
			if err != nil {
				return err
			}
			rr.Webhook = notifier
		}
		if btag := rule.GetBalancingTag(); len(btag) > 0 {
			brule, found := newBalancers[btag]
			if !found {
				return errors.New("balancer ", btag, " not found")
			}
			rr.Balancer = brule
		}
		if preserveAsyncState && index < len(oldRules) {
			if next, previous := asyncDNSCondition(rr.Condition), asyncDNSCondition(oldRules[index].Condition); next != nil && previous != nil {
				next.inheritState(previous)
			}
		}
	}

	r.balancers.Store(&newBalancers)
	r.rules.Store(&newRules)
	committed = true
	if shouldAppend {
		r.lastConfig = nil
	} else {
		r.lastConfig = proto.Clone(config).(*Config)
	}
	if !shouldAppend {
		closeWebhooks(oldRules)
	}
	return nil
}

func asyncDNSCondition(condition Condition) *AsyncDNSRouteMatcher {
	if chain, ok := condition.(*ConditionChan); ok {
		for _, item := range *chain {
			if matcher, ok := item.(*AsyncDNSRouteMatcher); ok {
				return matcher
			}
		}
	}
	return nil
}

func (r *Router) RemoveRule(tag string) error {
	if r.rules.Load() == nil {
		return common.ErrNoClue
	}
	if tag == "" {
		return errors.New("empty tag name!")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	oldRules := *r.rules.Load()
	newRules := make([]*Rule, 0, len(oldRules))
	var removed []*Rule
	for _, rule := range oldRules {
		if rule.RuleTag != tag {
			newRules = append(newRules, rule)
		} else {
			removed = append(removed, rule)
		}
	}
	r.rules.Store(&newRules)
	r.lastConfig = nil
	closeWebhooks(removed)
	return nil
}

func (r *Router) ListRule() []routing.Route {
	if r.rules.Load() == nil {
		return nil
	}
	rules := *r.rules.Load()
	ruleList := make([]routing.Route, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, &Route{
			outboundTag: rule.Tag,
			ruleTag:     rule.RuleTag,
		})
	}
	return ruleList
}

func (r *Router) pickRouteInternal(ctx routing.Context) (*Rule, routing.Context, error) {
	// The same aggregate budget spans all rules and both DNS strategy passes.
	wait := &asyncDNSRouteWaitContext{Context: ctx, connection: asyncDNSConnectionContext(ctx)}
	// SkipDNSResolve is set from DNS module.
	// the DOH remote server maybe a domain name,
	// this prevents cycle resolving dead loop
	skipDNSResolve := ctx.GetSkipDNSResolve()

	if r.domainStrategy == Config_IpOnDemand && !skipDNSResolve {
		ctx = contextWithDNSClient(r.ctx, ctx, r.dns)
	}
	wait.Context = ctx
	ctx = wait

	rules := *r.rules.Load()

	for _, rule := range rules {
		if rule.Apply(ctx) {
			return rule, ctx, nil
		}
	}

	if r.domainStrategy != Config_IpIfNonMatch || len(ctx.GetTargetDomain()) == 0 || skipDNSResolve {
		return nil, ctx, common.ErrNoClue
	}

	// Do not wrap wait in its own Context (which would recurse).
	wait.Context = contextWithDNSClient(r.ctx, wait.Context, r.dns)

	// Try applying rules again if we have IPs.
	for _, rule := range rules {
		if rule.Apply(ctx) {
			return rule, ctx, nil
		}
	}

	return nil, ctx, common.ErrNoClue
}

// Start implements common.Runnable.
func (r *Router) Start() error {
	if r.script != nil {
		if err := r.script.start(r); err != nil {
			return errors.New("failed to initialize routing script").Base(err)
		}
	}
	return nil
}

// closeWebhooks closes all background resources in the given rule set.
func closeWebhooks(rules []*Rule) {
	for _, rule := range rules {
		if rule.Webhook != nil {
			rule.Webhook.Close()
		}
		if closer, ok := rule.Condition.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}
}

// Close implements common.Closable.
func (r *Router) Close() error {
	if r.script != nil {
		r.script.close()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if rules := r.rules.Load(); rules != nil {
		closeWebhooks(*rules)
	}
	return nil
}

// GetOutboundGroupTags implements routing.Route.
func (r *Route) GetOutboundGroupTags() []string {
	return r.outboundGroupTags
}

// GetOutboundTag implements routing.Route.
func (r *Route) GetOutboundTag() string {
	return r.outboundTag
}

func (r *Route) GetRuleTag() string {
	return r.ruleTag
}

// Enabled reports whether routing was configured.
func (r *Router) Enabled() bool {
	return r != nil && r.rules.Load() != nil
}
