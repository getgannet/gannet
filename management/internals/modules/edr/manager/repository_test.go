package manager

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/edr"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/status"
	"github.com/netbirdio/netbird/util/crypt"
)

func newTestEDRConn(t *testing.T) (*db.Conn, *crypt.FieldEncrypt) {
	t.Helper()
	conn, err := db.OpenSqlite(context.Background(), t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	require.NoError(t, conn.AutoMigrate(&edr.Integration{}, &edr.Device{}, &edr.PeerBypass{}))

	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	enc, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)
	return conn, enc
}

func TestRepository_FailClosedWithoutFieldEncrypt(t *testing.T) {
	conn, enc := newTestEDRConn(t)
	ctx := context.Background()

	// Creating with nil fieldEncrypt must fail closed.
	unencryptedRepo := NewRepository(conn, nil)
	integ := &edr.Integration{
		AccountID:          "acc-1",
		Vendor:             edr.VendorFalcon,
		Enabled:            true,
		Groups:             []edr.GroupID{"grp-1"},
		CloudID:            "us-1",
		SyncInterval:       5,
		LastSyncedInterval: 24,
		Credentials: &edr.Credentials{
			ClientID: "secret-cid",
			Secret:   "super-secret-value",
		},
	}
	err := unencryptedRepo.CreateIntegration(ctx, integ)
	require.Error(t, err)

	// Store encrypted row, verify raw DB does NOT contain plaintext, and verify nil encryptor cannot read it.
	encryptedRepo := NewRepository(conn, enc)
	require.NoError(t, encryptedRepo.CreateIntegration(ctx, integ))

	var rawCreds string
	require.NoError(t, conn.DB(nil).Model(&edr.Integration{}).Select("credentials").Where("account_id = ? AND vendor = ?", "acc-1", edr.VendorFalcon).Scan(&rawCreds).Error)
	assert.NotEmpty(t, rawCreds)
	assert.NotContains(t, rawCreds, "super-secret-value")
	assert.NotContains(t, rawCreds, "secret-cid")

	_, err = unencryptedRepo.GetIntegration(ctx, "acc-1", edr.VendorFalcon)
	require.Error(t, err)
	_, err = unencryptedRepo.GetActiveIntegration(ctx, "acc-1")
	require.Error(t, err)
	_, err = unencryptedRepo.ListAllEnabledIntegrations(ctx)
	require.Error(t, err)
}

func TestRepository_CRUDDevicesBypassesAndAccountDeletion(t *testing.T) {
	conn, enc := newTestEDRConn(t)
	repo := NewRepository(conn, enc)
	ctx := context.Background()

	boolTrue := true
	integ := &edr.Integration{
		AccountID:          "acc-1",
		Vendor:             edr.VendorFleetDM,
		Enabled:            true,
		Groups:             []edr.GroupID{"grp-1", "grp-2"},
		APIURL:             "https://fleet.example.com",
		SyncInterval:       10,
		LastSyncedInterval: 24,
		StaleGraceMinutes:  30,
		StaleGraceNewPeers: true,
		MatchAttributes: &edr.MatchAttributes{
			FleetDM: &api.FleetDMMatchAttributes{
				DiskEncryptionEnabled: &boolTrue,
			},
		},
		Credentials: &edr.Credentials{
			APIToken: "fleet-token-123",
		},
		CreatedBy: "user-1",
	}

	require.NoError(t, repo.CreateIntegration(ctx, integ))
	assert.Positive(t, integ.ID)

	// Duplicate vendor for same account fails with AlreadyExists.
	dupErr := repo.CreateIntegration(ctx, integ.Copy())
	require.Error(t, dupErr)
	sErr, ok := status.FromError(dupErr)
	require.True(t, ok)
	assert.Equal(t, status.AlreadyExists, sErr.Type())

	// Get round-trips encrypted credentials and match attributes.
	got, err := repo.GetIntegration(ctx, "acc-1", edr.VendorFleetDM)
	require.NoError(t, err)
	assert.Equal(t, "fleet-token-123", got.Credentials.APIToken)
	assert.Equal(t, []edr.GroupID{"grp-1", "grp-2"}, got.Groups)
	require.NotNil(t, got.MatchAttributes)
	require.NotNil(t, got.MatchAttributes.FleetDM)
	require.NotNil(t, got.MatchAttributes.FleetDM.DiskEncryptionEnabled)
	assert.True(t, *got.MatchAttributes.FleetDM.DiskEncryptionEnabled)

	// Update integration.
	got.SyncInterval = 15
	got.Credentials.APIToken = "fleet-token-456"
	require.NoError(t, repo.UpdateIntegration(ctx, got))

	updated, err := repo.GetIntegration(ctx, "acc-1", edr.VendorFleetDM)
	require.NoError(t, err)
	assert.Equal(t, 15, updated.SyncInterval)
	assert.Equal(t, "fleet-token-456", updated.Credentials.APIToken)

	// ReplaceVendorDevices deduplicates and replaces atomically.
	now := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, repo.ReplaceVendorDevices(ctx, "acc-1", edr.VendorFleetDM, []*edr.Device{
		{DeviceID: "d1", SerialNumber: "SN1", Compliant: true, ZtaScore: -1, SyncedAt: now},
		{DeviceID: "d1", SerialNumber: "SN1", Compliant: true, ZtaScore: -1, SyncedAt: now},
		{DeviceID: "d2", SerialNumber: "SN2", Compliant: false, ZtaScore: -1, SyncedAt: now},
	}))
	devices, err := repo.ListDevices(ctx, "acc-1", edr.VendorFleetDM)
	require.NoError(t, err)
	assert.Len(t, devices, 2)

	require.NoError(t, repo.ReplaceVendorDevices(ctx, "acc-1", edr.VendorFleetDM, []*edr.Device{
		{DeviceID: "d3", SerialNumber: "SN3", Compliant: true, ZtaScore: -1, SyncedAt: now},
	}))
	devices, err = repo.ListDevices(ctx, "acc-1", edr.VendorFleetDM)
	require.NoError(t, err)
	require.Len(t, devices, 1)
	assert.Equal(t, edr.DeviceID("d3"), devices[0].DeviceID)

	// Peer bypass CRUD.
	require.NoError(t, repo.CreatePeerBypass(ctx, &edr.PeerBypass{AccountID: "acc-1", PeerID: "peer-1", BypassedBy: "user-1"}))
	bypassed, err := repo.IsPeerBypassed(ctx, "acc-1", "peer-1")
	require.NoError(t, err)
	assert.True(t, bypassed)

	bypasses, err := repo.ListPeerBypasses(ctx, "acc-1")
	require.NoError(t, err)
	require.Len(t, bypasses, 1)
	assert.Equal(t, edr.PeerID("peer-1"), bypasses[0].PeerID)

	// Seed a second account to confirm DeleteByAccount is isolated.
	other := integ.Copy()
	other.ID = 0
	other.AccountID = "acc-2"
	require.NoError(t, repo.CreateIntegration(ctx, other))

	require.NoError(t, repo.DeleteByAccount(ctx, "acc-1"))

	_, err = repo.GetIntegration(ctx, "acc-1", edr.VendorFleetDM)
	require.Error(t, err)
	devices, err = repo.ListDevices(ctx, "acc-1", edr.VendorFleetDM)
	require.NoError(t, err)
	assert.Empty(t, devices)
	bypasses, err = repo.ListPeerBypasses(ctx, "acc-1")
	require.NoError(t, err)
	assert.Empty(t, bypasses)

	// Account 2 remains intact.
	otherGot, err := repo.GetIntegration(ctx, "acc-2", edr.VendorFleetDM)
	require.NoError(t, err)
	assert.Equal(t, edr.AccountID("acc-2"), otherGot.AccountID)
}

func TestRepository_DeleteIntegrationBypassCleanupAndCorruptRowSkip(t *testing.T) {
	conn, enc := newTestEDRConn(t)
	repo := NewRepository(conn, enc)
	ctx := context.Background()

	// Seed active Falcon + disabled Intune + a peer bypass for acc-1.
	require.NoError(t, repo.CreateIntegration(ctx, &edr.Integration{
		AccountID:   "acc-1",
		Vendor:      edr.VendorFalcon,
		Enabled:     true,
		Groups:      []edr.GroupID{"grp-1"},
		CloudID:     "us-1",
		Credentials: &edr.Credentials{ClientID: "cid", Secret: "sec"},
	}))
	require.NoError(t, repo.CreateIntegration(ctx, &edr.Integration{
		AccountID:   "acc-1",
		Vendor:      edr.VendorIntune,
		Enabled:     false,
		Groups:      []edr.GroupID{"grp-1"},
		TenantID:    "tid",
		ClientID:    "cid",
		Credentials: &edr.Credentials{Secret: "sec"},
	}))
	require.NoError(t, repo.CreatePeerBypass(ctx, &edr.PeerBypass{AccountID: "acc-1", PeerID: "peer-1", BypassedBy: "user-1"}))

	// Deleting the disabled Intune integration preserves the active Falcon vendor's peer bypasses.
	require.NoError(t, repo.DeleteIntegration(ctx, "acc-1", edr.VendorIntune))
	bypassed, err := repo.IsPeerBypassed(ctx, "acc-1", "peer-1")
	require.NoError(t, err)
	assert.True(t, bypassed)

	// Deleting the last enabled integration cleans up account bypasses inside the transaction.
	require.NoError(t, repo.DeleteIntegration(ctx, "acc-1", edr.VendorFalcon))
	bypassed, err = repo.IsPeerBypassed(ctx, "acc-1", "peer-1")
	require.NoError(t, err)
	assert.False(t, bypassed)

	// ListAllEnabledIntegrations skips an individual corrupt row instead of failing all tenants.
	require.NoError(t, repo.CreateIntegration(ctx, &edr.Integration{
		AccountID:   "acc-good",
		Vendor:      edr.VendorHuntress,
		Enabled:     true,
		Groups:      []edr.GroupID{"grp-1"},
		Credentials: &edr.Credentials{APIKey: "hk", APISecret: "hs"},
	}))
	require.NoError(t, repo.CreateIntegration(ctx, &edr.Integration{
		AccountID:   "acc-corrupt",
		Vendor:      edr.VendorHuntress,
		Enabled:     true,
		Groups:      []edr.GroupID{"grp-1"},
		Credentials: &edr.Credentials{APIKey: "hk2", APISecret: "hs2"},
	}))
	require.NoError(t, conn.DB(nil).Model(&edr.Integration{}).
		Where("account_id = ?", "acc-corrupt").
		Update("credentials", "not-valid-ciphertext").Error)

	enabled, err := repo.ListAllEnabledIntegrations(ctx)
	require.NoError(t, err)
	require.Len(t, enabled, 1)
	assert.Equal(t, edr.AccountID("acc-good"), enabled[0].AccountID)
}
