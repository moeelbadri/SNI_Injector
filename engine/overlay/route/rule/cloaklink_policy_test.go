package rule_test

import (
	"errors"
	"net/netip"
	"strconv"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
)

func TestCloakLinkPolicyContract(t *testing.T) {
	p := rule.NewCloakLinkPolicy(rule.CloakLinkPolicyTag)
	input := rule.CloakLinkUpdate{BaseRevision: "0", Default: "vpn", Rules: []rule.CloakLinkRule{
		{ID: "instance-site", Route: "direct", Match: rule.CloakLinkMatch{Process: &rule.CloakLinkInstance{PID: 71, Birth: "134388258872818079"}, Wildcard: "*.Example.com"}},
		{ID: "ip-exception", Route: "direct", Match: rule.CloakLinkMatch{IPCIDR: "198.18.0.11/32"}},
	}}
	state, err := p.Apply(input)
	if err != nil || state.Revision != "1" || state.RuleCount != 2 {
		t.Fatalf("apply: %+v %v", state, err)
	}
	// Mutating a caller's request must not mutate the active policy.
	input.Rules[0].Match.Process.Birth = "1"
	for _, tc := range []struct {
		host, ip  string
		pid       uint32
		birth     uint64
		route, id string
	}{
		{"a.example.com", "198.18.0.10", 71, 134388258872818079, "direct", "instance-site"},
		{"deep.a.EXAMPLE.com.", "198.18.0.10", 71, 134388258872818079, "direct", "instance-site"},
		{"a.example.com", "198.18.0.10", 72, 134388258872818079, "vpn", ""},
		{"a.example.com", "198.18.0.10", 71, 134388258872818080, "vpn", ""},
		{"example.com", "198.18.0.10", 71, 134388258872818079, "vpn", ""},
		{"notexample.com", "198.18.0.10", 71, 134388258872818079, "vpn", ""},
		{"", "198.18.0.11", 0, 0, "direct", "ip-exception"},
		{"", "198.18.0.12", 0, 0, "vpn", ""},
	} {
		metadata := adapter.InboundContext{Domain: tc.host, Destination: M.Socksaddr{Addr: netip.MustParseAddr(tc.ip)}, ProcessInfo: &process.Info{ProcessID: tc.pid, ProcessBirth: tc.birth}}
		vpn := p.Match(&metadata)
		if vpn != (tc.route == "vpn") || metadata.CloakLinkDecision.RuleID != tc.id || metadata.CloakLinkDecision.Revision != "1" {
			t.Fatalf("%+v: %+v vpn=%v", tc, metadata.CloakLinkDecision, vpn)
		}
	}
	before := p.State()
	if _, err := p.Apply(rule.CloakLinkUpdate{BaseRevision: "0", Default: "direct"}); !errors.Is(err, rule.ErrCloakLinkRevision) {
		t.Fatalf("stale apply: %v", err)
	}
	for _, bad := range []rule.CloakLinkMatch{{}, {Wildcard: "ex*ample.com"}, {IPCIDR: "198.18.0.999/32"}, {Process: &rule.CloakLinkInstance{PID: 71, Birth: "0"}}} {
		if _, err := p.Apply(rule.CloakLinkUpdate{BaseRevision: "1", Default: "direct", Rules: []rule.CloakLinkRule{{ID: "bad", Route: "vpn", Match: bad}}}); err == nil {
			t.Fatalf("accepted invalid match %+v", bad)
		}
		if p.State() != before {
			t.Fatal("invalid apply replaced active policy")
		}
	}
	// Order, not specificity, wins. Repeated Match calls pin one decision even
	// if an update lands between the IPv6 guard and the terminal route rule.
	_, err = p.Apply(rule.CloakLinkUpdate{BaseRevision: "1", Default: "direct", Rules: []rule.CloakLinkRule{
		{ID: "broad", Route: "vpn", Match: rule.CloakLinkMatch{IPCIDR: "198.18.0.0/24"}},
		{ID: "narrow", Route: "direct", Match: rule.CloakLinkMatch{IPCIDR: "198.18.0.11/32"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	metadata := adapter.InboundContext{Destination: M.Socksaddr{Addr: netip.MustParseAddr("198.18.0.11")}}
	if !p.Match(&metadata) || metadata.CloakLinkDecision.RuleID != "broad" {
		t.Fatal("first matching rule must win")
	}
	_, err = p.Apply(rule.CloakLinkUpdate{BaseRevision: "2", Default: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Match(&metadata) || metadata.CloakLinkDecision.Revision != "2" {
		t.Fatal("in-flight decision changed")
	}
	fresh := adapter.InboundContext{Destination: metadata.Destination}
	if p.Match(&fresh) || fresh.CloakLinkDecision.Revision != "3" {
		t.Fatal("new flow did not use acknowledged revision")
	}
}

func TestCloakLinkConcurrentPublication(t *testing.T) {
	p := rule.NewCloakLinkPolicy(rule.CloakLinkPolicyTag)
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 10000 {
				m := adapter.InboundContext{Destination: M.Socksaddr{Addr: netip.MustParseAddr("203.0.113.71")}}
				vpn := p.Match(&m)
				d := m.CloakLinkDecision
				if d.Revision == "0" {
					if !vpn {
						t.Error("bootstrap must choose VPN")
					}
					continue
				}
				n, _ := strconv.Atoi(d.Revision)
				if vpn != (n%2 == 0) || d.RuleID != d.Revision {
					t.Errorf("torn snapshot: %+v vpn=%v", d, vpn)
					return
				}
			}
		}()
	}
	for i := 1; i <= 200; i++ {
		action := "direct"
		if i%2 == 0 {
			action = "vpn"
		}
		_, err := p.Apply(rule.CloakLinkUpdate{BaseRevision: strconv.Itoa(i - 1), Default: "vpn", Rules: []rule.CloakLinkRule{{ID: strconv.Itoa(i), Route: action, Match: rule.CloakLinkMatch{IPCIDR: "203.0.113.71/32"}}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	workers.Wait()
}
