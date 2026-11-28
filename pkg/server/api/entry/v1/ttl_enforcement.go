package entry

import (
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/server/ca"
	"github.com/spiffe/spire/proto/spire/common"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// enforceEntryTTLs applies the configured TTL policy to a registration entry
// before it is persisted.
//
// The ceiling here is the rotation-schedule maximum for the configured CA TTL:
// entries are stored rather than signed, so there is no live signer lifetime to
// consider. The signing path additionally tightens this to the active signer's
// remaining lifetime.
//
// In the default/audit mode this is a no-op and warnOnEntryTTLs records the
// "mark first" alert after persistence. In truncate mode the entry TTL fields
// are shortened in place; in reject mode an InvalidArgument error is returned.
func (s *Service) enforceEntryTTLs(log logrus.FieldLogger, entry *common.RegistrationEntry) error {
	if !s.ttlEnforcement.Enforces() || entry == nil {
		return nil
	}

	maxTTL := ca.MaxSVIDTTLForCATTL(s.caTTL)

	ttlFields := []struct {
		name string
		ttl  *int32
	}{
		{telemetry.X509SVIDTTL, &entry.X509SvidTtl},
		{telemetry.JWTSVIDTTL, &entry.JwtSvidTtl},
		{telemetry.WITSVIDTTL, &entry.WitSvidTtl},
	}

	for _, field := range ttlFields {
		requested := time.Duration(*field.ttl) * time.Second
		effective, exceeded := ca.CapTTLToMax(requested, maxTTL)
		if !exceeded {
			continue
		}

		ca.WarnOnTTLExceeds(log, maxTTL, s.caTTL, requested, field.name)

		switch s.ttlEnforcement {
		case ca.LifetimeEnforcementReject:
			return status.Errorf(codes.InvalidArgument,
				"registration entry %s (%s) exceeds the maximum lifetime guaranteed by scheduled authority rotation (%s)",
				field.name, requested, maxTTL)
		case ca.LifetimeEnforcementTruncate:
			cappedSeconds := int32(effective / time.Second)
			*field.ttl = cappedSeconds
			log.WithFields(logrus.Fields{
				telemetry.TTLName:      field.name,
				telemetry.RequestedTTL: requested.Seconds(),
				telemetry.MaxTTL:       maxTTL.Seconds(),
				telemetry.EffectiveTTL: (time.Duration(cappedSeconds) * time.Second).Seconds(),
			}).Info("Capping registration entry TTL to the lifetime guaranteed by scheduled authority rotation")
		}
	}

	return nil
}
