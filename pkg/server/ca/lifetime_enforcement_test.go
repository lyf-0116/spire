package ca

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParseLifetimeEnforcement(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    LifetimeEnforcement
		wantErr bool
	}{
		{in: "", want: ""},
		{in: "audit", want: LifetimeEnforcementAudit},
		{in: "warn", want: LifetimeEnforcementWarn},
		{in: "truncate", want: LifetimeEnforcementTruncate},
		{in: "reject", want: LifetimeEnforcementReject},
		{in: "nope", wantErr: true},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseLifetimeEnforcement(tc.in)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestLifetimeEnforcementEnforces(t *testing.T) {
	require.False(t, LifetimeEnforcement("").Enforces())
	require.False(t, LifetimeEnforcementAudit.Enforces())
	require.False(t, LifetimeEnforcementWarn.Enforces())
	require.True(t, LifetimeEnforcementTruncate.Enforces())
	require.True(t, LifetimeEnforcementReject.Enforces())
}

func TestEffectiveMaxTTLAtSigning(t *testing.T) {
	hour := time.Hour

	for _, tc := range []struct {
		name           string
		authorityLife  time.Duration
		remaining      time.Duration
		remainingKnown bool
		want           time.Duration
	}{
		{
			name:          "rotation bound only when remaining unknown",
			authorityLife: hour,
			want:          10 * time.Minute,
		},
		{
			name:           "ample remaining keeps rotation bound",
			authorityLife:  hour,
			remaining:      hour,
			remainingKnown: true,
			want:           10 * time.Minute,
		},
		{
			name:           "near expiry tightens to remaining lifetime",
			authorityLife:  24 * time.Hour,
			remaining:      30 * time.Minute,
			remainingKnown: true,
			want:           30 * time.Minute,
		},
		{
			name:           "rotation cap of seven days applies",
			authorityLife:  90 * 24 * time.Hour,
			remaining:      90 * 24 * time.Hour,
			remainingKnown: true,
			want:           MaxSVIDTTL(),
		},
		{
			name:           "expired signer yields negative ceiling",
			authorityLife:  hour,
			remaining:      -time.Minute,
			remainingKnown: true,
			want:           -time.Minute,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EffectiveMaxTTLAtSigning(tc.authorityLife, tc.remaining, tc.remainingKnown)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestCapTTLToMax(t *testing.T) {
	maxTTL := 10 * time.Minute

	for _, tc := range []struct {
		name       string
		requested  time.Duration
		maxTTL     time.Duration
		wantTTL    time.Duration
		wantCapped bool
	}{
		{name: "unset ttl is untouched", requested: 0, maxTTL: maxTTL, wantTTL: 0},
		{name: "negative ttl is untouched", requested: -time.Minute, maxTTL: maxTTL, wantTTL: -time.Minute},
		{name: "within cap", requested: 9 * time.Minute, maxTTL: maxTTL, wantTTL: 9 * time.Minute},
		{name: "at cap", requested: 10 * time.Minute, maxTTL: maxTTL, wantTTL: 10 * time.Minute},
		{name: "over cap is capped", requested: time.Hour, maxTTL: maxTTL, wantTTL: maxTTL, wantCapped: true},
		{name: "non positive ceiling never caps", requested: time.Hour, maxTTL: 0, wantTTL: time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, capped := CapTTLToMax(tc.requested, tc.maxTTL)
			require.Equal(t, tc.wantTTL, got)
			require.Equal(t, tc.wantCapped, capped)
		})
	}
}
