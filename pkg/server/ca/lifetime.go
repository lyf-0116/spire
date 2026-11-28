package ca

import (
	"fmt"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/common/telemetry"
)

const (
	activationThresholdDivisor = 6
	activationThresholdCap     = 7 * 24 * time.Hour
)

// LifetimeEnforcement selects how requested credential lifetimes that exceed
// the maximum guaranteed by scheduled authority rotation are handled.
//
// The zero value and LifetimeEnforcementAudit preserve the historical
// behavior: the request is admitted and an alert is recorded ("mark first").
// Operators can later switch to LifetimeEnforcementTruncate or
// LifetimeEnforcementReject to actually enforce the ceiling ("then block").
type LifetimeEnforcement string

const (
	// LifetimeEnforcementAudit only records the structured over-cap alert.
	// Long-lived legacy registrations keep working while they are remediated.
	LifetimeEnforcementAudit LifetimeEnforcement = "audit"

	// LifetimeEnforcementWarn is an alias for LifetimeEnforcementAudit.
	LifetimeEnforcementWarn LifetimeEnforcement = "warn"

	// LifetimeEnforcementTruncate shortens the issued lifetime to the
	// effective ceiling instead of rejecting the request.
	LifetimeEnforcementTruncate LifetimeEnforcement = "truncate"

	// LifetimeEnforcementReject refuses requests that exceed the ceiling.
	LifetimeEnforcementReject LifetimeEnforcement = "reject"
)

// ParseLifetimeEnforcement parses a configured enforcement mode. An empty
// value selects the migration-safe audit behavior.
func ParseLifetimeEnforcement(mode string) (LifetimeEnforcement, error) {
	switch LifetimeEnforcement(mode) {
	case "", LifetimeEnforcementAudit, LifetimeEnforcementWarn,
		LifetimeEnforcementTruncate, LifetimeEnforcementReject:
		return LifetimeEnforcement(mode), nil
	default:
		return "", fmt.Errorf("invalid TTL enforcement mode %q: must be one of %q, %q, %q, or %q",
			mode, LifetimeEnforcementAudit, LifetimeEnforcementWarn,
			LifetimeEnforcementTruncate, LifetimeEnforcementReject)
	}
}

// Enforces reports whether the mode actively changes or rejects over-cap
// requests, as opposed to only recording an alert.
func (m LifetimeEnforcement) Enforces() bool {
	return m == LifetimeEnforcementTruncate || m == LifetimeEnforcementReject
}

// WarnOnIncompatibleTTL warns when a requested TTL cannot be guaranteed by the
// configured authority rotation schedule. Unspecified TTLs use defaults, which
// are checked separately at startup.
func WarnOnIncompatibleTTL(log logrus.FieldLogger, caTTL, ttl time.Duration, name string) {
	maxTTL := MaxSVIDTTLForCATTL(caTTL)
	WarnOnTTLExceeds(log, maxTTL, caTTL, ttl, name)
}

// WarnOnTTLExceeds emits the over-cap alert using a ceiling computed by the
// caller. This allows the operator-facing maximum to be derived from the same
// signing-time source as enforcement (active signer lifetime plus rotation
// schedule) instead of from only the configured CA TTL.
func WarnOnTTLExceeds(log logrus.FieldLogger, maxTTL, caTTL, ttl time.Duration, name string) {
	if ttl <= 0 || ttl <= maxTTL {
		return
	}
	log.WithFields(logrus.Fields{
		telemetry.Alert:        true,
		telemetry.AlertType:    telemetry.ShortenedLifetimeAlertType,
		telemetry.TTLName:      name,
		telemetry.RequestedTTL: ttl.Seconds(),
		telemetry.MaxTTL:       maxTTL.Seconds(),
		telemetry.CATTL:        caTTL.Seconds(),
	}).Warn("Requested TTL exceeds the lifetime guaranteed by scheduled authority rotation; shorter lifetimes may be issued")
}

// EffectiveMaxTTLAtSigning returns the maximum credential lifetime that can be
// honored at the moment of signing.
//
// It reconciles the two historical sources of the ceiling:
//   - the rotation-schedule guarantee, MaxSVIDTTLForCATTL(authorityLifetime),
//     where authorityLifetime is the signer authority's total lifetime; and
//   - the signer's actual remaining lifetime (remaining), when known.
//
// The returned value is therefore the single source of truth for both the
// operator-facing alert and enforcement. A negative result means the active
// signer has already expired.
func EffectiveMaxTTLAtSigning(authorityLifetime, remaining time.Duration, remainingKnown bool) time.Duration {
	maxTTL := MaxSVIDTTLForCATTL(authorityLifetime)
	if remainingKnown && remaining < maxTTL {
		maxTTL = remaining
	}
	return maxTTL
}

// CapTTLToMax applies an effective ceiling to an explicitly requested TTL.
// Unset TTLs (<= 0, which resolve to defaults inside the credential builder)
// are returned untouched. When the request exceeds a positive ceiling, the
// ceiling is returned and capped is true. A non-positive ceiling is returned
// as-is so callers can treat an expired/unusable signer as an error.
func CapTTLToMax(requested, maxTTL time.Duration) (effective time.Duration, capped bool) {
	if requested <= 0 || maxTTL <= 0 {
		return requested, false
	}
	if requested > maxTTL {
		return maxTTL, true
	}
	return requested, false
}

// MaxSVIDTTL returns the maximum SVID lifetime that scheduled authority rotation
// can guarantee without shortening the issued lifetime.
func MaxSVIDTTL() time.Duration {
	return activationThresholdCap
}

// MaxSVIDTTLForCATTL returns the maximum SVID lifetime guaranteed by scheduled
// rotation for the configured CA/signing key TTL.
func MaxSVIDTTLForCATTL(caTTL time.Duration) time.Duration {
	return min(caTTL/activationThresholdDivisor, activationThresholdCap)
}

// MinCATTLForSVIDTTL returns the minimum CA/signing key TTL needed to accommodate
// the given SVID TTL. TTLs above MaxSVIDTTL cannot be guaranteed by rotation.
func MinCATTLForSVIDTTL(svidTTL time.Duration) time.Duration {
	return svidTTL * activationThresholdDivisor
}
