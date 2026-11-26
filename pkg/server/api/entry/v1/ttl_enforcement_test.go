package entry

import (
	"testing"
	"time"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/spire/pkg/server/ca"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func newEnforcementEntryService(mode ca.LifetimeEnforcement) *Service {
	return New(Config{
		CATTL:          24 * time.Hour, // guarantees a 4h maximum
		TTLEnforcement: mode,
	})
}

func TestEnforceEntryTTLsAuditLeavesEntryUntouched(t *testing.T) {
	service := newEnforcementEntryService(ca.LifetimeEnforcementAudit)
	log, _ := test.NewNullLogger()
	registrationEntry := &common.RegistrationEntry{
		X509SvidTtl: 18000, // 5h > 4h cap
	}

	require.NoError(t, service.enforceEntryTTLs(log, registrationEntry))
	require.Equal(t, int32(18000), registrationEntry.X509SvidTtl)
}

func TestEnforceEntryTTLsTruncateCapsEntry(t *testing.T) {
	service := newEnforcementEntryService(ca.LifetimeEnforcementTruncate)
	log, _ := test.NewNullLogger()
	registrationEntry := &common.RegistrationEntry{
		X509SvidTtl: 18000, // 5h
		JwtSvidTtl:  18000,
		WitSvidTtl:  60, // within cap, untouched
	}

	require.NoError(t, service.enforceEntryTTLs(log, registrationEntry))
	require.Equal(t, int32(14400), registrationEntry.X509SvidTtl)
	require.Equal(t, int32(14400), registrationEntry.JwtSvidTtl)
	require.Equal(t, int32(60), registrationEntry.WitSvidTtl)
}

func TestEnforceEntryTTLsRejectRefusesEntry(t *testing.T) {
	service := newEnforcementEntryService(ca.LifetimeEnforcementReject)
	log, _ := test.NewNullLogger()
	registrationEntry := &common.RegistrationEntry{
		X509SvidTtl: 18000,
	}

	err := service.enforceEntryTTLs(log, registrationEntry)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Contains(t, err.Error(), "exceeds the maximum lifetime")
	// Rejection must not mutate the candidate entry.
	require.Equal(t, int32(18000), registrationEntry.X509SvidTtl)
}

func TestEnforceEntryTTLsWithinCapAllowed(t *testing.T) {
	for _, mode := range []ca.LifetimeEnforcement{
		ca.LifetimeEnforcementAudit,
		ca.LifetimeEnforcementTruncate,
		ca.LifetimeEnforcementReject,
	} {
		service := newEnforcementEntryService(mode)
		log, _ := test.NewNullLogger()
		registrationEntry := &common.RegistrationEntry{X509SvidTtl: 60}

		require.NoError(t, service.enforceEntryTTLs(log, registrationEntry))
		require.Equal(t, int32(60), registrationEntry.X509SvidTtl)
	}
}
