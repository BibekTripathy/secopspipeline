package demo

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sync/atomic"

	"github.com/BibekTripathy/SecOpsPipeline/internal/authlimit"
)

const (
	saltBytes     = 32
	visitorPrefix = "demo-visitor:"
	// visitorHexLen is the number of hex characters kept from the HMAC.
	visitorHexLen = 16
)

// Hasher turns a client address into the anonymous audit identity
// "demo-visitor:<hash>" without ever storing the address.
//
// The hash is the first 16 hex characters (64 bits) of HMAC-SHA256 keyed with
// a random per-epoch salt over authlimit.Key(addr). Truncation is fine: the
// value only has to tell visitors apart within one epoch, for rate limits and
// attribution, and a collision merely makes two visitors share a limit. The
// HMAC with a secret salt is what protects visitors: the IPv4 space is small
// enough to enumerate, so an unkeyed or publicly salted hash could be
// reversed by brute force, whereas without the salt the hash cannot be
// checked against any candidate address. The salt exists only in memory,
// is replaced by Rotate at every reset, and is never written to disk, logs
// or any rendered form. IPv6 addresses are grouped by /64 and IPv4-mapped
// IPv6 addresses equal their IPv4 form, exactly as the limiter keys them.
//
// A Hasher is safe for concurrent use.
type Hasher struct {
	salt atomic.Pointer[[saltBytes]byte]
}

// NewHasher returns a Hasher with a fresh random salt.
func NewHasher() (*Hasher, error) {
	h := &Hasher{}
	if err := h.Rotate(); err != nil {
		return nil, err
	}
	return h, nil
}

// Rotate replaces the salt with a new random one. Afterwards no hash issued
// before can be reproduced; the old salt is not retained. On error the
// current salt is kept.
func (h *Hasher) Rotate() error {
	var s [saltBytes]byte
	if _, err := rand.Read(s[:]); err != nil {
		return fmt.Errorf("generate visitor salt: %w", err)
	}
	h.salt.Store(&s)
	return nil
}

// Visitor returns "demo-visitor:" followed by 16 lowercase hex characters.
// An invalid addr is keyed as authlimit.Key keys it ("unknown"), so all such
// requests share one visitor.
func (h *Hasher) Visitor(addr netip.Addr) string {
	salt := h.salt.Load()
	mac := hmac.New(sha256.New, salt[:])
	mac.Write([]byte(authlimit.Key(addr)))
	return visitorPrefix + hex.EncodeToString(mac.Sum(nil))[:visitorHexLen]
}
