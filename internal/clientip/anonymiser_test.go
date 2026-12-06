package clientip

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

func anonFor(a netip.Addr) string {
	if !a.IsValid() {
		return "demo-visitor:unknown"
	}
	return "demo-visitor:aaaabbbbccccdddd"
}

func renderBoth(info Info) string {
	var text, js bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("request", info.LogAttrs()...)
	slog.New(slog.NewJSONHandler(&js, nil)).Info("request", info.LogAttrs()...)
	return text.String() + js.String()
}

func TestAnonymiserHidesRawAddress(t *testing.T) {
	r, err := New([]string{"10.0.0.0/8"}, "CF-Connecting-IP")
	if err != nil {
		t.Fatal(err)
	}
	r.SetAnonymiser(anonFor)

	cases := []struct {
		name    string
		info    Info
		raw     string
		proxied bool
	}{
		{"direct", r.Resolve(req("198.51.100.20:5000")), "198.51.100.20", false},
		{"direct v6", r.Resolve(req("[2001:db8::5]:5000")), "2001:db8::5", false},
		{"cf header", r.Resolve(req("10.0.0.2:5000", hdr{"CF-Connecting-IP", "203.0.113.77"})), "203.0.113.77", true},
		{"xff", r.Resolve(req("10.0.0.2:5000", hdr{"X-Forwarded-For", "203.0.113.88, 10.0.0.3"})), "203.0.113.88", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			info := c.info
			if info.Visitor == "" {
				t.Fatal("Visitor not set")
			}
			if !info.Client.IsValid() || info.Client.String() != c.raw {
				t.Fatalf("Client = %v, must stay the real address for in-memory use", info.Client)
			}
			if got := info.ClientString(); got != info.Visitor {
				t.Fatalf("ClientString = %q, want %q", got, info.Visitor)
			}
			attrs := info.LogAttrs()
			if attrs[0] != "client_ip" || attrs[1] != "demo-visitor:aaaabbbbccccdddd" {
				t.Fatalf("attrs = %v", attrs)
			}
			out := renderBoth(info)
			if strings.Contains(out, c.raw) {
				t.Errorf("rendered log contains raw address %s: %s", c.raw, out)
			}
			if c.proxied {
				if !strings.Contains(out, "peer=10.0.0.2") || !strings.Contains(out, `"peer":"10.0.0.2"`) {
					t.Errorf("peer (the proxy) missing: %s", out)
				}
			} else if strings.Contains(out, "peer") {
				t.Errorf("peer logged without proxy: %s", out)
			}
		})
	}
}

func TestAnonymiserUnparsablePeer(t *testing.T) {
	r, err := New(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	r.SetAnonymiser(anonFor)
	info := r.Resolve(req("garbage"))
	if info.ClientString() != "demo-visitor:unknown" {
		t.Fatalf("got %q", info.ClientString())
	}
}

func TestNoAnonymiserUnchanged(t *testing.T) {
	r, err := New([]string{"10.0.0.0/8"}, "CF-Connecting-IP")
	if err != nil {
		t.Fatal(err)
	}
	info := r.Resolve(req("10.0.0.2:5000", hdr{"CF-Connecting-IP", "203.0.113.77"}))
	if info.Visitor != "" || info.ClientString() != "203.0.113.77" {
		t.Fatalf("info = %+v", info)
	}
	if out := renderBoth(info); !strings.Contains(out, "client_ip=203.0.113.77") || !strings.Contains(out, "peer=10.0.0.2") {
		t.Fatalf("unexpected output: %s", out)
	}
	r.SetAnonymiser(nil)
	if r.Resolve(req("198.51.100.20:1")).Visitor != "" {
		t.Fatal("nil anonymiser set a visitor")
	}
}

func TestNilResolverNoAnonymiser(t *testing.T) {
	var r *Resolver
	if info := r.Resolve(req("198.51.100.20:1")); info.Visitor != "" || info.ClientString() != "198.51.100.20" {
		t.Fatalf("info = %+v", info)
	}
}

func TestLimitKey(t *testing.T) {
	r, err := New([]string{"10.0.0.0/8"}, "CF-Connecting-IP")
	if err != nil {
		t.Fatal(err)
	}
	cf := hdr{"CF-Connecting-IP", "203.0.113.77"}

	// Without an anonymiser the key is authlimit's, exactly as before.
	for _, tc := range []struct{ remote, want string }{
		{"198.51.100.20:5000", "198.51.100.20"},
		{"[2001:db8:1:2:3::5]:5000", "2001:db8:1:2::/64"},
		{"not-an-address", "unknown"},
	} {
		if got := r.Resolve(req(tc.remote)).LimitKey(); got != tc.want {
			t.Errorf("LimitKey(%s) = %q, want %q", tc.remote, got, tc.want)
		}
	}
	if got := r.Resolve(req("10.0.0.2:5000", cf)).LimitKey(); got != "203.0.113.77" {
		t.Errorf("LimitKey behind a proxy = %q, want the forwarded client", got)
	}

	// With one, the visitor is the key and the address does not appear.
	r.SetAnonymiser(anonFor)
	got := r.Resolve(req("10.0.0.2:5000", cf)).LimitKey()
	if got != "demo-visitor:aaaabbbbccccdddd" || strings.Contains(got, "203.0.113.77") {
		t.Errorf("LimitKey with a visitor = %q", got)
	}
}
