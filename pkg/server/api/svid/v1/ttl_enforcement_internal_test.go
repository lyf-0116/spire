package svid

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/url"
	"testing"
	"time"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	svidv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/svid/v1"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/server/api/rpccontext"
	"github.com/spiffe/spire/pkg/server/ca"
	"github.com/spiffe/spire/test/clock"
	"github.com/spiffe/spire/test/fakes/fakeserverca"
	"github.com/spiffe/spire/test/testkey"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var enforcementTestKey = testkey.MustEC256()

func enforcementCSR(t *testing.T, spiffeID spiffeid.ID) []byte {
	t.Helper()
	template := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: "enforcement"},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		URIs:               []*url.URL{spiffeID.URL()},
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, template, enforcementTestKey)
	require.NoError(t, err)
	return csr
}

func newEnforcementService(t *testing.T, mode ca.LifetimeEnforcement, mockClock *clock.Mock) (*Service, *fakeserverca.CA) {
	t.Helper()
	if mockClock == nil {
		mockClock = clock.NewMock(t)
	}
	trustDomain := spiffeid.RequireTrustDomainFromString("example.org")
	fakeCA := fakeserverca.New(t, trustDomain, &fakeserverca.Options{Clock: mockClock})
	service := New(Config{
		ServerCA:       fakeCA,
		TrustDomain:    trustDomain,
		CATTL:          time.Hour,
		Clock:          mockClock,
		TTLEnforcement: mode,
	})
	return service, fakeCA
}

func enforcementContext() context.Context {
	log, _ := test.NewNullLogger()
	return rpccontext.WithLogger(context.Background(), log)
}

func TestSigningTTLCeilingUsesLiveSigner(t *testing.T) {
	mockClock := clock.NewMock(t)
	service, fakeCA := newEnforcementService(t, ca.LifetimeEnforcementAudit, mockClock)

	maxTTL, caTTL := service.signingTTLCeiling(telemetry.X509SVIDTTL)
	require.Equal(t, time.Hour, caTTL)
	require.Equal(t, 10*time.Minute, maxTTL)

	maxTTL, _ = service.signingTTLCeiling(telemetry.JWTSVIDTTL)
	require.Equal(t, 10*time.Minute, maxTTL)

	// Near active CA expiration the ceiling tightens to remaining lifetime.
	mockClock.Set(fakeCA.X509CA().NotAfter.Add(-2 * time.Minute))
	maxTTL, _ = service.signingTTLCeiling(telemetry.X509SVIDTTL)
	require.Equal(t, 2*time.Minute, maxTTL)
}

func TestMintX509SVIDTTLEnforcement(t *testing.T) {
	trustDomain := spiffeid.RequireTrustDomainFromString("example.org")
	workloadID := spiffeid.RequireFromPath(trustDomain, "/workload1")
	csr := enforcementCSR(t, workloadID)
	ctx := enforcementContext()

	t.Run("audit mode keeps the requested lifetime", func(t *testing.T) {
		service, fakeCA := newEnforcementService(t, ca.LifetimeEnforcementAudit, nil)
		now := fakeCA.Clock().Now()

		resp, err := service.MintX509SVID(ctx, &svidv1.MintX509SVIDRequest{Csr: csr, Ttl: 1200})
		require.NoError(t, err)
		require.Equal(t, now.Add(20*time.Minute).Unix(), resp.Svid.ExpiresAt)
	})

	t.Run("truncate mode caps to guaranteed maximum", func(t *testing.T) {
		mockClock := clock.NewMock(t)
		service, _ := newEnforcementService(t, ca.LifetimeEnforcementTruncate, mockClock)

		resp, err := service.MintX509SVID(ctx, &svidv1.MintX509SVIDRequest{Csr: csr, Ttl: 1200})
		require.NoError(t, err)
		require.Equal(t, mockClock.Now().Add(10*time.Minute).Unix(), resp.Svid.ExpiresAt)

		leaf, err := x509.ParseCertificate(resp.Svid.CertChain[0])
		require.NoError(t, err)
		require.Equal(t, mockClock.Now().UTC().Add(10*time.Minute), leaf.NotAfter)
	})

	t.Run("reject mode refuses over-cap TTL", func(t *testing.T) {
		service, _ := newEnforcementService(t, ca.LifetimeEnforcementReject, nil)

		_, err := service.MintX509SVID(ctx, &svidv1.MintX509SVIDRequest{Csr: csr, Ttl: 1200})
		require.Error(t, err)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Contains(t, err.Error(), "exceeds the maximum lifetime")
	})

	t.Run("within-cap TTL is unaffected in all modes", func(t *testing.T) {
		for _, mode := range []ca.LifetimeEnforcement{
			ca.LifetimeEnforcementAudit,
			ca.LifetimeEnforcementTruncate,
			ca.LifetimeEnforcementReject,
		} {
			mockClock := clock.NewMock(t)
			service, _ := newEnforcementService(t, mode, mockClock)

			resp, err := service.MintX509SVID(ctx, &svidv1.MintX509SVIDRequest{Csr: csr, Ttl: 300})
			require.NoError(t, err)
			require.Equal(t, mockClock.Now().Add(5*time.Minute).Unix(), resp.Svid.ExpiresAt)
		}
	})
}
