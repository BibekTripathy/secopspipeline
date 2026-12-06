package demo

import (
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
)

var visitorRE = regexp.MustCompile(`^demo-visitor:[0-9a-f]{16}$`)

func newTestHasher(t *testing.T) *Hasher {
	t.Helper()
	h, err := NewHasher()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestVisitorStableWithinEpoch(t *testing.T) {
	h := newTestHasher(t)
	a := netip.MustParseAddr("203.0.113.7")
	if h.Visitor(a) != h.Visitor(a) {
		t.Fatal("same address gave different hashes within one epoch")
	}
	if h.Visitor(a) == h.Visitor(netip.MustParseAddr("203.0.113.8")) {
		t.Fatal("different IPv4 addresses collided")
	}
}

func TestVisitorRotateChangesHash(t *testing.T) {
	h := newTestHasher(t)
	a := netip.MustParseAddr("203.0.113.7")
	before := h.Visitor(a)
	if err := h.Rotate(); err != nil {
		t.Fatal(err)
	}
	if after := h.Visitor(a); after == before {
		t.Fatalf("hash %q unchanged after Rotate", after)
	}
}

func TestVisitorIPv6Grouping(t *testing.T) {
	h := newTestHasher(t)
	a := h.Visitor(netip.MustParseAddr("2001:db8:1:2::1"))
	b := h.Visitor(netip.MustParseAddr("2001:db8:1:2:ffff:ffff:ffff:ffff"))
	c := h.Visitor(netip.MustParseAddr("2001:db8:1:3::1"))
	if a != b {
		t.Fatalf("same /64 gave different hashes: %q vs %q", a, b)
	}
	if a == c {
		t.Fatalf("different /64 gave the same hash %q", a)
	}
	if h.Visitor(netip.MustParseAddr("fe80::1%eth0")) != h.Visitor(netip.MustParseAddr("fe80::2")) {
		t.Fatal("zone changed the grouping")
	}
}

func TestVisitorV4MappedEqualsV4(t *testing.T) {
	h := newTestHasher(t)
	if h.Visitor(netip.MustParseAddr("::ffff:198.51.100.9")) != h.Visitor(netip.MustParseAddr("198.51.100.9")) {
		t.Fatal("v4-mapped v6 differs from the v4 form")
	}
}

func TestVisitorFormat(t *testing.T) {
	h := newTestHasher(t)
	for _, s := range []string{"203.0.113.7", "2001:db8::1", "::ffff:10.0.0.1"} {
		if v := h.Visitor(netip.MustParseAddr(s)); !visitorRE.MatchString(v) {
			t.Errorf("Visitor(%s) = %q, want demo-visitor: + 16 lowercase hex", s, v)
		}
	}
	// An invalid address is keyed as "unknown": well formed and stable.
	v := h.Visitor(netip.Addr{})
	if !visitorRE.MatchString(v) || v != h.Visitor(netip.Addr{}) {
		t.Errorf("invalid addr gave %q", v)
	}
}

func TestVisitorIndependentSalts(t *testing.T) {
	a, b := newTestHasher(t), newTestHasher(t)
	addr := netip.MustParseAddr("203.0.113.7")
	if a.Visitor(addr) == b.Visitor(addr) {
		t.Fatal("two hashers with independent salts agreed")
	}
}

func TestVisitorDoesNotContainIP(t *testing.T) {
	h := newTestHasher(t)
	for _, s := range []string{"203.0.113.7", "2001:db8:1:2::1"} {
		v := h.Visitor(netip.MustParseAddr(s))
		if strings.Contains(v, s) || strings.Contains(v, strings.ReplaceAll(s, ".", "")) {
			t.Errorf("hash %q contains the address %s", v, s)
		}
	}
}

func TestVisitorConcurrentWithRotate(t *testing.T) {
	h := newTestHasher(t)
	addr := netip.MustParseAddr("203.0.113.7")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if v := h.Visitor(addr); !visitorRE.MatchString(v) {
					t.Errorf("bad visitor %q", v)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if err := h.Rotate(); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
