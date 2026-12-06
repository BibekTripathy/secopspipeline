// Package clientip resolves the real client address of an HTTP request when
// the gateway sits behind a reverse proxy such as cloudflared.
//
// The rule: forwarding headers are read ONLY when the direct TCP peer is
// inside a configured trusted CIDR. From any other peer they are ignored
// entirely, so a client that reaches the gateway directly cannot claim to be
// someone else by sending CF-Connecting-IP or X-Forwarded-For.
//
// The package imports only the standard library and authlimit (itself
// standard-library only) so any other package, including config, can use its
// parsing functions without an import cycle.
package clientip

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/BibekTripathy/SecOpsPipeline/internal/authlimit"
)

// maxXFFEntries bounds how many X-Forwarded-For entries are examined,
// counted from the right, so a hostile header cannot make resolution costly.
const maxXFFEntries = 32

// xff is the always-available fallback header.
const xff = "X-Forwarded-For"

// ParseTrusted parses trusted-proxy CIDRs. Anything that would silently
// misbehave is an error: a bare IP, host bits set, /0 (it would trust every
// peer and let anyone spoof their address), and IPv4-mapped IPv6 prefixes
// (peers are unmapped before matching, so those could never match).
func ParseTrusted(cidrs []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(cidrs))
	for i, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, fmt.Errorf("entry %d is empty", i)
		}
		if !strings.Contains(s, "/") {
			return nil, fmt.Errorf("entry %d %q is not CIDR notation; for a single host use e.g. 10.0.0.5/32", i, raw)
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("entry %d %q is not a valid CIDR: %v", i, raw, err)
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("entry %d %q is an IPv4-mapped IPv6 prefix; use the IPv4 form (peers are unmapped before matching, so it could never match)", i, raw)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("entry %d %q would trust every peer and let anyone spoof their address; list the real proxy networks", i, raw)
		}
		if m := p.Masked(); p != m {
			return nil, fmt.Errorf("entry %d %q has host bits set; did you mean %s?", i, raw, m)
		}
		out = append(out, p)
	}
	return out, nil
}

// ValidateHeader checks the configured client-IP header. Empty is allowed and
// means X-Forwarded-For only. X-Forwarded-For itself is rejected because it
// is always the fallback and has list semantics.
func ValidateHeader(name string) error {
	if name == "" {
		return nil
	}
	for i := 0; i < len(name); i++ {
		if !isTokenChar(name[i]) {
			return fmt.Errorf("%q is not a valid HTTP header name (invalid character %q at position %d)", name, name[i], i)
		}
	}
	if strings.EqualFold(name, xff) {
		return fmt.Errorf("%q is always used as the fallback; set a single-IP header such as CF-Connecting-IP, or \"\" for X-Forwarded-For only", name)
	}
	return nil
}

// isTokenChar reports whether c is an RFC 9110 token character.
func isTokenChar(c byte) bool {
	switch {
	case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// Info is the outcome of resolving one request.
type Info struct {
	// Client is the resolved client address; invalid when RemoteAddr could
	// not be parsed.
	Client netip.Addr
	// Peer is the direct TCP peer taken from RemoteAddr.
	Peer netip.Addr
	// ViaProxy is true when Peer is a trusted proxy.
	ViaProxy bool
	// Visitor, when non-empty, is an anonymised stand-in for Client set by
	// the Resolver's anonymiser. ClientString (and so LogAttrs) then renders
	// it instead of the address, so logs never name the raw client. Client
	// itself stays valid for memory-only uses such as limiter keys.
	Visitor string
}

// ClientString renders the client for logs: Visitor when set, otherwise
// Client, "unknown" when invalid.
func (i Info) ClientString() string {
	if i.Visitor != "" {
		return i.Visitor
	}
	if !i.Client.IsValid() {
		return "unknown"
	}
	return i.Client.String()
}

// LimitKey is the key rate limiters use for this client: the anonymised
// Visitor when one is set (so a limiter never holds a raw address in demo
// mode), otherwise authlimit.Key of the client address, exactly as before.
func (i Info) LimitKey() string {
	if i.Visitor != "" {
		return i.Visitor
	}
	return authlimit.Key(i.Client)
}

// LogAttrs returns the slog key/value pairs every log line naming a client
// uses: "client_ip", and "peer" (the direct TCP peer) only when the request
// came through a trusted proxy, where it differs from the client.
func (i Info) LogAttrs() []any {
	attrs := []any{"client_ip", i.ClientString()}
	if i.ViaProxy {
		peer := "unknown"
		if i.Peer.IsValid() {
			peer = i.Peer.String()
		}
		attrs = append(attrs, "peer", peer)
	}
	return attrs
}

// Resolver resolves client addresses. The zero value and a nil *Resolver
// trust no proxy.
type Resolver struct {
	trusted []netip.Prefix
	header  string
	anon    func(netip.Addr) string
}

// SetAnonymiser makes Resolve fill Info.Visitor with f(client), so log lines
// carry the anonymised value instead of the address. Call it before serving;
// it is not safe to call concurrently with Resolve. nil (the default) keeps
// the plain behaviour.
func (r *Resolver) SetAnonymiser(f func(netip.Addr) string) {
	r.anon = f
}

// New builds a Resolver from configuration values.
func New(trustedCIDRs []string, header string) (*Resolver, error) {
	trusted, err := ParseTrusted(trustedCIDRs)
	if err != nil {
		return nil, fmt.Errorf("trusted proxies: %w", err)
	}
	if err := ValidateHeader(header); err != nil {
		return nil, fmt.Errorf("client ip header: %w", err)
	}
	return &Resolver{trusted: trusted, header: header}, nil
}

func (r *Resolver) isTrusted(a netip.Addr) bool {
	if r == nil || !a.IsValid() {
		return false
	}
	for _, p := range r.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// normalize strips any zone and unmaps IPv4-mapped IPv6 addresses.
func normalize(a netip.Addr) netip.Addr {
	return a.WithZone("").Unmap()
}

func parsePeer(remoteAddr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return normalize(ap.Addr())
	}
	if a, err := netip.ParseAddr(remoteAddr); err == nil {
		return normalize(a)
	}
	return netip.Addr{}
}

// Resolve returns the client address for req. Headers are consulted only if
// the direct peer is a trusted proxy.
func (r *Resolver) Resolve(req *http.Request) Info {
	info := r.resolve(req)
	if r != nil && r.anon != nil {
		info.Visitor = r.anon(info.Client)
	}
	return info
}

func (r *Resolver) resolve(req *http.Request) Info {
	peer := parsePeer(req.RemoteAddr)
	info := Info{Client: peer, Peer: peer}
	if !r.isTrusted(peer) {
		return info
	}
	info.ViaProxy = true

	if r.header != "" {
		if vals := req.Header.Values(r.header); len(vals) == 1 {
			if a, err := netip.ParseAddr(strings.TrimSpace(vals[0])); err == nil && a.Zone() == "" {
				info.Client = a.Unmap()
				return info
			}
		}
	}
	if c, ok := r.fromXFF(req.Header.Values(xff)); ok {
		info.Client = c
	}
	return info
}

// fromXFF walks X-Forwarded-For from the right, skipping trusted proxies.
// ok is false when the caller should fall back to the peer.
func (r *Resolver) fromXFF(lines []string) (netip.Addr, bool) {
	if len(lines) == 0 {
		return netip.Addr{}, false
	}
	entries := strings.Split(strings.Join(lines, ","), ",")
	n := 0
	for i := len(entries) - 1; i >= 0; i-- {
		if n == maxXFFEntries {
			return netip.Addr{}, false
		}
		n++
		a, ok := parseXFFEntry(strings.TrimSpace(entries[i]))
		if !ok {
			return netip.Addr{}, false
		}
		if !r.isTrusted(a) {
			return a, true
		}
		if i == 0 {
			return a, true
		}
	}
	return netip.Addr{}, false
}

func parseXFFEntry(s string) (netip.Addr, bool) {
	if s == "" {
		return netip.Addr{}, false
	}
	var a netip.Addr
	if ap, err := netip.ParseAddrPort(s); err == nil {
		a = ap.Addr()
	} else if a, err = netip.ParseAddr(s); err != nil {
		return netip.Addr{}, false
	}
	if a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

type ctxKey struct{}

// Wrap resolves the client once per request and stores the Info in the
// request context for From.
func (r *Resolver) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx := context.WithValue(req.Context(), ctxKey{}, r.Resolve(req))
		next.ServeHTTP(w, req.WithContext(ctx))
	})
}

// From returns the Info stored by Wrap. Without the middleware it returns the
// bare peer, ViaProxy false, and never reads any header.
func From(req *http.Request) Info {
	if info, ok := req.Context().Value(ctxKey{}).(Info); ok {
		return info
	}
	peer := parsePeer(req.RemoteAddr)
	return Info{Client: peer, Peer: peer}
}
