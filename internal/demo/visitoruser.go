package demo

import (
	"context"
	"errors"
	"fmt"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

// VisitorUsername is the reserved user that anonymous pushes are recorded
// against (held_pushes.actor_user_id is a foreign key to users). It is always
// disabled, so no token can authenticate as it. The per-visitor audit
// identity "demo-visitor:<hash>" is a different, per-request string.
const VisitorUsername = "demo-visitor"

// EnsureVisitorUser returns the reserved visitor user, creating it disabled
// on first use. An existing user of that name that is enabled is refused:
// someone could hold a token for it, and demo mode must not start with an
// account that can authenticate under the visitors' name.
func EnsureVisitorUser(ctx context.Context, db *store.DB) (auth.User, error) {
	u, err := db.UserByUsername(ctx, VisitorUsername)
	switch {
	case err == nil:
		if !u.Disabled {
			return auth.User{}, fmt.Errorf("demo: user %q exists and is enabled; it is reserved for anonymous visitors and must be disabled or removed before demo mode can start", VisitorUsername)
		}
		return u, nil
	case errors.Is(err, store.ErrNotFound):
		u, err = db.CreateUser(ctx, auth.User{Username: VisitorUsername, Disabled: true})
		if err != nil {
			return auth.User{}, fmt.Errorf("demo: create reserved user: %w", err)
		}
		return u, nil
	default:
		return auth.User{}, fmt.Errorf("demo: look up reserved user: %w", err)
	}
}
