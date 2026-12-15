package controller

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

func TestSendUpdatesFromDataSuppressesPostureChecksForUnvalidatedPeer(t *testing.T) {
	ctx := context.Background()
	reason := types.UpdateReason{Resource: types.UpdateResourcePeer, Operation: types.UpdateOperationUpdate}

	testCases := []struct {
		name           string
		validatedPeers map[string]struct{}
		wantChecks     int
	}{
		{
			name:           "populated set without the peer",
			validatedPeers: map[string]struct{}{"other-peer": {}},
			wantChecks:     0,
		},
		{
			name:           "populated set with the peer",
			validatedPeers: map[string]struct{}{"peer-1": {}},
			wantChecks:     1,
		},
		{
			name:           "nil set validates every peer",
			validatedPeers: nil,
			wantChecks:     1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			settingsManager := settings.NewMockManager(ctrl)
			settingsManager.EXPECT().
				GetExtraSettings(gomock.Any(), "account-1").
				Return(&types.ExtraSettings{}, nil)

			appMetrics, err := telemetry.NewDefaultAppMetrics(ctx)
			require.NoError(t, err)
			controllerMetrics, err := newMetrics(appMetrics.UpdateChannelMetrics())
			require.NoError(t, err)

			updateManager := update_channel.NewPeersUpdateManager(nil)
			updates := updateManager.CreateChannel(ctx, "peer-1")
			t.Cleanup(func() { updateManager.CloseChannel(context.Background(), "peer-1") })

			c := &Controller{
				settingsManager:    settingsManager,
				peersUpdateManager: updateManager,
				metrics:            controllerMetrics,
				config:             &config.Config{},
			}

			peer := &nmdata.Peer{
				ID:   "peer-1",
				IP:   netip.MustParseAddr("100.64.0.2"),
				Meta: nmdata.PeerSystemMeta{WtVersion: "0.59.0"},
			}
			nmData := &networkmap.NetworkMapData{
				Network: &nmdata.Network{
					Identifier: "network-1",
					Net:        net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(16, 32)},
				},
				AccountSettings: &nmdata.AccountSettingsInfo{},
				DNSSettings:     &nmdata.DNSSettings{},
				Peers:           map[string]*nmdata.Peer{"peer-1": peer},
				Groups:          map[string]*nmdata.Group{"all": {ID: "all", Name: "All", Peers: []string{"peer-1"}}},
				Policies: []*nmdata.Policy{
					{
						ID:                  "policy-1",
						Enabled:             true,
						SourcePostureChecks: []string{"pc-1"},
						Rules: []*nmdata.PolicyRule{
							{
								ID:           "rule-1",
								Enabled:      true,
								Sources:      []string{"all"},
								Destinations: []string{"all"},
								Action:       string(types.PolicyTrafficActionAccept),
								Protocol:     string(types.PolicyRuleProtocolALL),
							},
						},
					},
				},
				PostureChecks: map[string]*nmdata.PostureChecks{
					"pc-1": {
						ID: "pc-1",
						Checks: nmdata.ChecksDefinition{
							ProcessCheck: &nmdata.ProcessCheck{
								Processes: []nmdata.Process{{LinuxPath: "/usr/bin/test"}},
							},
						},
					},
				},
				ValidatedPeers: tc.validatedPeers,
			}

			require.NoError(t, c.sendUpdatesFromData(ctx, "account-1", nmData, []*nmdata.Peer{peer}, reason))

			select {
			case msg := <-updates:
				require.NotNil(t, msg)
				require.NotNil(t, msg.Update)
				assert.Len(t, msg.Update.Checks, tc.wantChecks)
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for streamed update")
			}
		})
	}
}
