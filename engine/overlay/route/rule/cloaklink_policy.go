package rule

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/x/list"
	"go4.org/netipx"
	"golang.org/x/net/idna"
)

const CloakLinkPolicyTag = "cloaklink-live"

const (
	CloakLinkProxySocksInbound = "lan-socks"
	CloakLinkProxyHTTPInbound  = "lan-http"
)

// Proxy inbounds must never attribute a remote LAN client to a local process.
// A loopback client can match only when Windows found its unambiguous owner,
// and the proxy engine's own process is always suppressed.
func SuppressCloakLinkProcess(inbound string, source netip.Addr, pid uint32) bool {
	if inbound != CloakLinkProxySocksInbound && inbound != CloakLinkProxyHTTPInbound {
		return false
	}
	return !source.IsLoopback() || pid == uint32(os.Getpid())
}

var ErrCloakLinkRevision = errors.New("policy revision conflict; read active revision before retrying")

// Revisions and FILETIME values use strings so JavaScript cannot lose precision.
type CloakLinkInstance struct {
	PID   uint32 `json:"pid"`
	Birth string `json:"birth"`
}

type CloakLinkMatch struct {
	EXE      string             `json:"exe,omitempty"`
	Process  *CloakLinkInstance `json:"process,omitempty"`
	IPCIDR   string             `json:"ipCidr,omitempty"`
	Domain   string             `json:"domain,omitempty"`
	Wildcard string             `json:"wildcard,omitempty"`
}

type CloakLinkRule struct {
	ID    string         `json:"id"`
	Route string         `json:"route"`
	Match CloakLinkMatch `json:"match"`
}

type CloakLinkUpdate struct {
	BaseRevision string          `json:"baseRevision"`
	Default      string          `json:"default"`
	Rules        []CloakLinkRule `json:"rules"`
}

type CloakLinkState struct {
	Revision  string `json:"revision"`
	Default   string `json:"default"`
	RuleCount int    `json:"ruleCount"`
}

type cloakLinkCompiledRule struct {
	id, route, exe, domain, wildcard string
	pid                              uint32
	birth                            uint64
	prefix                           netip.Prefix
}

type cloakLinkSnapshot struct {
	state CloakLinkState
	rules []cloakLinkCompiledRule
}

// This policy is not a watched LocalRuleSet: only immutable snapshots are read
// by routing threads. No caller-owned request data is retained after Apply.
type CloakLinkPolicy struct {
	tag       string
	updates   sync.Mutex
	active    atomic.Pointer[cloakLinkSnapshot]
	callbacks list.List[adapter.RuleSetUpdateCallback]
}

var _ adapter.RuleSet = (*CloakLinkPolicy)(nil)

func NewCloakLinkPolicy(tag string) *CloakLinkPolicy {
	p := &CloakLinkPolicy{tag: tag}
	p.active.Store(&cloakLinkSnapshot{state: CloakLinkState{Revision: "0", Default: "vpn"}})
	return p
}

func (p *CloakLinkPolicy) State() CloakLinkState { return p.active.Load().state }

func cloakLinkRoute(value string) bool { return value == "vpn" || value == "direct" }

func cloakLinkDomain(value string) (string, error) {
	host, err := idna.Lookup.ToASCII(strings.TrimSuffix(value, "."))
	host = strings.ToLower(host)
	if err != nil || len(host) == 0 || len(host) > 253 {
		return "", errors.New("invalid hostname")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid hostname label")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("invalid hostname character")
			}
		}
	}
	return host, nil
}

func compileCloakLinkRule(input CloakLinkRule) (cloakLinkCompiledRule, error) {
	r := cloakLinkCompiledRule{id: input.ID, route: input.Route}
	if len(r.id) == 0 || len(r.id) > 128 || !cloakLinkRoute(r.route) {
		return r, errors.New("rule needs ID (1–128 bytes) and vpn/direct route")
	}
	m := input.Match
	if m == (CloakLinkMatch{}) {
		return r, errors.New("rule needs a match condition")
	}
	if m.EXE != "" {
		if !filepath.IsAbs(m.EXE) || !strings.EqualFold(filepath.Ext(m.EXE), ".exe") {
			return r, errors.New("exe must be an absolute .exe path")
		}
		r.exe = strings.ToLower(filepath.Clean(m.EXE))
	}
	if m.Process != nil {
		birth, err := strconv.ParseUint(m.Process.Birth, 10, 64)
		if err != nil || birth == 0 || m.Process.PID == 0 || m.Process.PID == 4 {
			return r, errors.New("process needs a non-system PID and nonzero decimal creation time")
		}
		r.pid, r.birth = m.Process.PID, birth
	}
	if m.IPCIDR != "" {
		prefix, err := netip.ParsePrefix(m.IPCIDR)
		if err != nil {
			return r, fmt.Errorf("ipCidr: %w", err)
		}
		r.prefix = prefix.Masked()
	}
	if m.Domain != "" && m.Wildcard != "" {
		return r, errors.New("choose domain or wildcard, not both")
	}
	var err error
	if m.Domain != "" {
		r.domain, err = cloakLinkDomain(m.Domain)
	}
	if m.Wildcard != "" {
		if !strings.HasPrefix(m.Wildcard, "*.") {
			return r, errors.New("wildcard must start with *.")
		}
		r.wildcard, err = cloakLinkDomain(strings.TrimPrefix(m.Wildcard, "*."))
	}
	return r, err
}

// Apply publishes only after every rule validates. A conflict or validation
// error leaves the old snapshot untouched. Success is the runtime acknowledgement.
func (p *CloakLinkPolicy) Apply(input CloakLinkUpdate) (CloakLinkState, error) {
	if !cloakLinkRoute(input.Default) || len(input.Rules) > 1000 {
		return p.State(), errors.New("default must be vpn/direct; at most 1000 rules")
	}
	rules := make([]cloakLinkCompiledRule, len(input.Rules))
	ids := make(map[string]bool, len(rules))
	for i, rule := range input.Rules {
		if ids[rule.ID] {
			return p.State(), fmt.Errorf("duplicate rule ID %q", rule.ID)
		}
		ids[rule.ID] = true
		compiled, err := compileCloakLinkRule(rule)
		if err != nil {
			return p.State(), fmt.Errorf("rule %d: %w", i, err)
		}
		rules[i] = compiled
	}
	p.updates.Lock()
	defer p.updates.Unlock()
	previous := p.State()
	if input.BaseRevision != previous.Revision {
		return previous, ErrCloakLinkRevision
	}
	number, _ := strconv.ParseUint(previous.Revision, 10, 64)
	if number == ^uint64(0) {
		return previous, errors.New("revision exhausted; restart engine")
	}
	next := CloakLinkState{Revision: strconv.FormatUint(number+1, 10), Default: input.Default, RuleCount: len(rules)}
	p.active.Store(&cloakLinkSnapshot{state: next, rules: rules})
	return next, nil
}

func (r cloakLinkCompiledRule) match(m *adapter.InboundContext) bool {
	if r.exe != "" && (m.ProcessInfo == nil || !strings.EqualFold(filepath.Clean(m.ProcessInfo.ProcessPath), r.exe)) {
		return false
	}
	if r.pid != 0 && (m.ProcessInfo == nil || r.pid != m.ProcessInfo.ProcessID || r.birth != m.ProcessInfo.ProcessBirth) {
		return false
	}
	if r.prefix.IsValid() && !r.prefix.Contains(m.Destination.Addr.Unmap()) {
		return false
	}
	if r.domain != "" || r.wildcard != "" {
		host := m.Domain
		if host == "" {
			host = m.Destination.Fqdn
		}
		host, err := cloakLinkDomain(host)
		if err != nil {
			return false
		}
		if r.domain != "" && host != r.domain {
			return false
		}
		if r.wildcard != "" && !strings.HasSuffix(host, "."+r.wildcard) {
			return false
		}
	}
	return true
}

func (p *CloakLinkPolicy) Match(metadata *adapter.InboundContext) bool {
	if metadata.CloakLinkDecision == nil {
		snapshot := p.active.Load()
		decision := &adapter.CloakLinkDecision{Revision: snapshot.state.Revision, Route: snapshot.state.Default}
		for _, rule := range snapshot.rules {
			if rule.match(metadata) {
				decision.RuleID, decision.Route = rule.id, rule.route
				break
			}
		}
		metadata.CloakLinkDecision = decision
	}
	return metadata.CloakLinkDecision.Route == "vpn"
}

func (p *CloakLinkPolicy) Name() string                                                  { return p.tag }
func (p *CloakLinkPolicy) String() string                                                { return "cloaklink-live" }
func (p *CloakLinkPolicy) StartContext(context.Context, *adapter.HTTPStartContext) error { return nil }
func (p *CloakLinkPolicy) PostStart() error                                              { return nil }
func (p *CloakLinkPolicy) Metadata() adapter.RuleSetMetadata {
	return adapter.RuleSetMetadata{ContainsProcessRule: true}
}
func (p *CloakLinkPolicy) ExtractIPSet() []*netipx.IPSet { return nil }
func (p *CloakLinkPolicy) IncRef()                       {}
func (p *CloakLinkPolicy) DecRef()                       {}
func (p *CloakLinkPolicy) Cleanup()                      {}
func (p *CloakLinkPolicy) Close() error                  { return nil }
func (p *CloakLinkPolicy) RegisterCallback(callback adapter.RuleSetUpdateCallback) *list.Element[adapter.RuleSetUpdateCallback] {
	p.updates.Lock()
	defer p.updates.Unlock()
	return p.callbacks.PushBack(callback)
}
func (p *CloakLinkPolicy) UnregisterCallback(element *list.Element[adapter.RuleSetUpdateCallback]) {
	p.updates.Lock()
	defer p.updates.Unlock()
	p.callbacks.Remove(element)
}
