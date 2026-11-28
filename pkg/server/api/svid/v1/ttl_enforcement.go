package svid

import (
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/server/ca"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The active signer accessors are satisfied by both *ca.CA and
// *fakeserverca.CA. Other ServerCA implementations simply fall back to the
// configured CA TTL for the rotation schedule bound.
type (
	x509CARemainingSource interface {
		X509CA() *ca.X509CA
	}
	jwtKeyRemainingSource interface {
		JWTKey() *ca.JWTKey
	}
	witKeyRemainingSource interface {
		WITKey() *ca.WITKey
	}
)

// ttlDecision describes how a requested TTL was resolved at signing time.
type ttlDecision struct {
	RequestedTTL time.Duration
	MaxTTL       time.Duration
	EffectiveTTL time.Duration
	// Exceeded is true when the request asked for more than the ceiling.
	Exceeded bool
	// Capped is true when truncation changed the TTL that gets signed.
	Capped bool
}

// signingTTLCeiling recomputes the guaranteed TTL ceiling at the moment of
// signing. The rotation-schedule bound is derived from the active authority's
// real lifetime and then tightened to the signer's actual remaining lifetime.
// The returned configuredCATTL is retained for operator-facing continuity.
func (s *Service) signingTTLCeiling(ttlName string) (maxTTL time.Duration, configuredCATTL time.Duration) {
	configuredCATTL = s.caTTL
	// The divisor term is the rotation-plan guarantee parameterized by the
	// configured/scheduled authority TTL. The live signer state below only
	// tightens it to the authority's actual remaining lifetime.
	authorityLifetime := s.caTTL

	var remaining time.Duration
	remainingKnown := false
	now := s.clock.Now()

	switch ttlName {
	case telemetry.JWTSVIDTTL:
		if source, ok := s.ca.(jwtKeyRemainingSource); ok {
			if key := source.JWTKey(); key != nil && !key.NotAfter.IsZero() {
				remaining = key.NotAfter.Sub(now)
				remainingKnown = true
			}
		}
	case telemetry.WITSVIDTTL:
		if source, ok := s.ca.(witKeyRemainingSource); ok {
			if key := source.WITKey(); key != nil && !key.NotAfter.IsZero() {
				remaining = key.NotAfter.Sub(now)
				remainingKnown = true
			}
		}
	default:
		// X509 workload SVIDs and downstream CA SVIDs are signed by the X509 CA.
		if source, ok := s.ca.(x509CARemainingSource); ok {
			if x509CA := source.X509CA(); x509CA != nil {
				if cert := x509CA.Certificate; cert != nil {
					notAfter := x509CA.NotAfter
					if notAfter.IsZero() {
						notAfter = cert.NotAfter
					}
					if !notAfter.IsZero() {
						remaining = notAfter.Sub(now)
						remainingKnown = true
					}
				}
			}
		}
	}

	return ca.EffectiveMaxTTLAtSigning(authorityLifetime, remaining, remainingKnown), configuredCATTL
}

// warnRequestedTTL emits the historical over-cap alert using the signing-time
// ceiling. It is used on the audit-only path; enforcing modes emit the alert
// from capRequestedTTL to avoid duplicate entries.
func (s *Service) warnRequestedTTL(log logrus.FieldLogger, ttlName string, requested time.Duration) {
	if s.ttlEnforcement.Enforces() {
		return
	}
	maxTTL, caTTL := s.signingTTLCeiling(ttlName)
	ca.WarnOnTTLExceeds(log, maxTTL, caTTL, requested, ttlName)
}

// capRequestedTTL applies the configured TTL enforcement before signing.
//
// In the default/audit mode it leaves the request untouched so that existing
// deployments with long-lived registrations keep working ("mark first"). In
// truncate mode it shortens the TTL to the effective ceiling; in reject mode it
// returns an InvalidArgument status error. The returned decision lets callers
// record the actual effective interval in the audit trail.
func (s *Service) capRequestedTTL(log logrus.FieldLogger, ttlName string, requested time.Duration) (time.Duration, ttlDecision, error) {
	decision := ttlDecision{
		RequestedTTL: requested,
		EffectiveTTL: requested,
	}

	if requested <= 0 || !s.ttlEnforcement.Enforces() {
		return requested, decision, nil
	}

	maxTTL, caTTL := s.signingTTLCeiling(ttlName)
	decision.MaxTTL = maxTTL

	if maxTTL <= 0 {
		err := status.Errorf(codes.FailedPrecondition,
			"cannot issue %s: the active signing authority has no remaining lifetime", ttlName)
		return 0, decision, err
	}

	effective, exceeded := ca.CapTTLToMax(requested, maxTTL)
	if !exceeded {
		return requested, decision, nil
	}

	decision.Exceeded = true
	ca.WarnOnTTLExceeds(log, maxTTL, caTTL, requested, ttlName)

	switch s.ttlEnforcement {
	case ca.LifetimeEnforcementReject:
		return 0, decision, status.Errorf(codes.InvalidArgument,
			"requested %s (%s) exceeds the maximum lifetime guaranteed by scheduled authority rotation (%s)",
			ttlName, requested, maxTTL)
	case ca.LifetimeEnforcementTruncate:
		decision.Capped = true
		decision.EffectiveTTL = effective
		log.WithFields(logrus.Fields{
			telemetry.TTLName:      ttlName,
			telemetry.RequestedTTL: requested.Seconds(),
			telemetry.MaxTTL:       maxTTL.Seconds(),
			telemetry.EffectiveTTL: effective.Seconds(),
		}).Info("Capping requested TTL to the lifetime guaranteed by scheduled authority rotation")
		return effective, decision, nil
	default:
		return requested, decision, nil
	}
}

// ttlAuditFields reports the effective-interval audit fields for a capped TTL.
func ttlAuditFields(decision ttlDecision) logrus.Fields {
	if !decision.Capped {
		return nil
	}
	return logrus.Fields{
		telemetry.RequestedTTL: decision.RequestedTTL.Seconds(),
		telemetry.MaxTTL:       decision.MaxTTL.Seconds(),
		telemetry.EffectiveTTL: decision.EffectiveTTL.Seconds(),
	}
}
