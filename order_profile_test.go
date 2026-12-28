package fastcert

import (
	"errors"
	"testing"
)

func TestResolveOrderProfile(t *testing.T) {
	for _, tc := range []struct {
		name, requested string
		hasIP           bool
		advertised      []string
		want            string
		wantErr         bool
	}{
		{name: "DNS automatic uses tlsserver", requested: ProfileAuto, advertised: []string{ProfileShortlived, ProfileTLSServer}, want: ProfileTLSServer},
		{name: "IP automatic uses shortlived", requested: ProfileAuto, hasIP: true, advertised: []string{ProfileTLSServer, ProfileShortlived}, want: ProfileShortlived},
		{name: "IP automatic without profiles uses default", requested: ProfileAuto, hasIP: true},
		{name: "DNS automatic without matching profile uses default", requested: ProfileAuto, advertised: []string{"custom"}},
		{name: "IP missing shortlived rejects", requested: ProfileAuto, hasIP: true, advertised: []string{ProfileTLSServer}, wantErr: true},
		{name: "empty selector is automatic", advertised: []string{ProfileTLSServer}, want: ProfileTLSServer},
		{name: "explicit normalized", requested: " SHORTLIVED ", advertised: []string{ProfileShortlived}, want: ProfileShortlived},
		{name: "explicit CA profile", requested: "custom", advertised: []string{"custom"}, want: "custom"},
		{name: "explicit unsupported", requested: "custom", advertised: []string{ProfileTLSServer}, wantErr: true},
		{name: "explicit unsupported no profiles", requested: "custom", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveOrderProfile(tc.requested, tc.hasIP, tc.advertised)
			if got != tc.want || (err != nil) != tc.wantErr || tc.wantErr && !errors.Is(err, ErrValidation) {
				t.Fatalf("got profile=%q error=%v, want profile=%q validation error=%v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
