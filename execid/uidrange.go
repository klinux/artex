package execid

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// EnvUIDRange is the environment variable that sets the per-task uid range.
const EnvUIDRange = "ARTEX_TASK_UID_RANGE"

// Default per-task uid range (design D1): it fits the 65 536 ids a rootless
// Docker, Podman or userns-remap container maps.
const (
	DefaultUIDLow  = 20000
	DefaultUIDHigh = 29999
)

// Ids no per-task range may contain.
const (
	// systemIDMax is the top of the image's system accounts and groups.
	systemIDMax = 999
	// nobodyID is nobody/nogroup; 65535 above it is (uid16_t)-1, which some
	// interfaces read as "no change". Ranges stop below both.
	nobodyID = 65534
)

// UIDRange is an inclusive range of per-task uids; gid = uid.
type UIDRange struct {
	Low, High uint32
}

// DefaultUIDRange is 20000-29999.
func DefaultUIDRange() UIDRange { return UIDRange{Low: DefaultUIDLow, High: DefaultUIDHigh} }

// Size is the number of uids in the range: the allocations one epoch allows.
func (r UIDRange) Size() int { return int(r.High) - int(r.Low) + 1 }

// Contains reports whether uid is in the range.
func (r UIDRange) Contains(uid uint32) bool { return uid >= r.Low && uid <= r.High }

func (r UIDRange) String() string { return fmt.Sprintf("%d-%d", r.Low, r.High) }

// ParseUIDRange reads "LOW-HIGH". Empty means the default range. The result
// is not validated; call Validate.
func ParseUIDRange(raw string) (UIDRange, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultUIDRange(), nil
	}
	lo, hi, ok := strings.Cut(raw, "-")
	if !ok {
		return UIDRange{}, fmt.Errorf("%s=%q: want LOW-HIGH, e.g. %d-%d", EnvUIDRange, raw, DefaultUIDLow, DefaultUIDHigh)
	}
	l, err1 := strconv.ParseUint(strings.TrimSpace(lo), 10, 32)
	h, err2 := strconv.ParseUint(strings.TrimSpace(hi), 10, 32)
	if err := errors.Join(err1, err2); err != nil {
		return UIDRange{}, fmt.Errorf("%s=%q: want LOW-HIGH with decimal ids: %w", EnvUIDRange, raw, err)
	}
	return UIDRange{Low: uint32(l), High: uint32(h)}, nil
}

// Validate checks that the range fits a 16-bit user namespace map and stays
// clear of root, the system accounts, nobody/nogroup, the overflow id and every
// id in reserved (the legacy executor uid and gid).
func (r UIDRange) Validate(reserved ...uint32) error {
	if r.Low > r.High {
		return fmt.Errorf("%s %s: low is above high", EnvUIDRange, r)
	}
	if r.High >= nobodyID {
		return fmt.Errorf("%s %s: ids must stay below %d (nobody, and the 65 536 ids a user namespace maps)", EnvUIDRange, r, nobodyID)
	}
	if r.Low <= systemIDMax {
		return fmt.Errorf("%s %s: ids 0-%d are root and the system accounts", EnvUIDRange, r, systemIDMax)
	}
	for _, id := range reserved {
		if r.Contains(id) {
			return fmt.Errorf("%s %s contains the reserved id %d (the legacy executor uid/gid)", EnvUIDRange, r, id)
		}
	}
	return nil
}

// Identity is the uid/gid a task or conversation runs its agent processes as.
type Identity struct {
	UID uint32
	GID uint32
}

// IdentityFor returns the identity of an allocated uid: gid = uid.
func IdentityFor(uid uint32) Identity { return Identity{UID: uid, GID: uid} }
