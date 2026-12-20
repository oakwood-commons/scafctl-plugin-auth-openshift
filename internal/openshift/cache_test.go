// Copyright 2025-2026 Oakwood Commons
// SPDX-License-Identifier: Apache-2.0

package openshift

import (
	"context"
	"strings"
	"testing"

	sdkplugin "github.com/oakwood-commons/scafctl-plugin-sdk/plugin"
	"github.com/oakwood-commons/scafctl-plugin-sdk/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCacheListSorted verifies cacheList returns entries in a stable,
// sorted-by-key order regardless of the secret store's iteration order.
func TestCacheListSorted(t *testing.T) {
	fake := newFakeHostService()
	ctx := hostContext(fake)
	host := newFakeHostClient(fake)

	const prefix = keyPrefix + "sorttest."
	// Seed keys out of order; each entry's APIServer mirrors its key suffix so
	// the resulting Hostname reflects key ordering.
	seed := map[string]string{
		prefix + "c": "https://c",
		prefix + "a": "https://a",
		prefix + "b": "https://b",
	}
	for key, apiServer := range seed {
		require.NoError(t, cacheSet(ctx, host, key, &cacheEntry{
			AccessToken: "tok",
			Kind:        kindUser,
			APIServer:   apiServer,
		}))
	}

	results, err := cacheList(ctx, host, prefix)
	require.NoError(t, err)
	require.Len(t, results, 3)

	hostnames := make([]string, len(results))
	for i, r := range results {
		hostnames[i] = r.Hostname
	}
	assert.Equal(t, []string{"https://a", "https://b", "https://c"}, hostnames,
		"cacheList output must be sorted by key")
}

// TestSecretPrefixScoping verifies that all openshift cache keys use the host
// auth-handler secret scope ("scafctl.auth.openshift."), that fakeHostService
// rejects unscoped keys and list patterns across all secret operations, and
// that cache helpers interoperate with plugintest.NewFakeHostClient enforcing
// the same prefix over gRPC.
func TestSecretPrefixScoping(t *testing.T) {
	const wantPrefix = "scafctl.auth.openshift."

	assert.Equal(t, wantPrefix, keyPrefix)

	prefix := profileKeyPrefix("work")
	userKey := userTokenKey(prefix, "https://api.example.com:6443")
	saKey := saTokenKey(prefix, "https://api.example.com:6443", "default", "builder", "aud")
	activeKey := activeClusterKey(prefix)

	for _, key := range []string{prefix, userKey, saKey, activeKey} {
		assert.True(t, strings.HasPrefix(key, wantPrefix), "key %q must start with %q", key, wantPrefix)
	}

	t.Run("fake host enforces prefix scope on all secret RPCs", func(t *testing.T) {
		fake := newFakeHostService()
		ctx := hostContext(fake)
		host := newFakeHostClient(fake)

		// Unscoped keys and patterns must be rejected.
		require.Error(t, host.SetSecret(ctx, "openshift.legacy.key", "val"))
		_, _, err := host.GetSecret(ctx, "openshift.legacy.key")
		require.Error(t, err)
		require.Error(t, host.DeleteSecret(ctx, "openshift.legacy.key"))

		_, err = host.ListSecretsByPrefix(ctx, "openshift.legacy.")
		require.Error(t, err)
		_, err = host.ListSecretsByPrefix(ctx, "")
		require.Error(t, err)
		_, err = host.ListSecrets(ctx, "scafctl.auth.openshift.*")
		require.Error(t, err)

		// Scoped operations succeed and isolate entries by prefix.
		require.NoError(t, host.SetSecret(ctx, userKey, "tok-val"))
		got, found, err := host.GetSecret(ctx, userKey)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, "tok-val", got)

		names, err := host.ListSecretsByPrefix(ctx, prefix)
		require.NoError(t, err)
		assert.Equal(t, []string{userKey}, names)

		require.NoError(t, host.DeleteSecret(ctx, userKey))
		_, found, err = host.GetSecret(ctx, userKey)
		require.NoError(t, err)
		assert.False(t, found)
	})

	t.Run("cache round-trip over real SDK plugintest bufconn host", func(t *testing.T) {
		host, fakeSrv := plugintest.NewFakeHostClient(t, plugintest.WithAllowedSecretPrefix(wantPrefix))
		ctx := sdkplugin.WithHostClient(context.Background(), host)

		// Seed an unrelated out-of-scope secret directly to verify it stays invisible.
		require.NoError(t, fakeSrv.PutSecret("other.plugin.secret", "hidden"))

		require.NoError(t, cacheSet(ctx, host, userKey, &cacheEntry{
			AccessToken: "bufconn-tok",
			Kind:        kindUser,
			APIServer:   "https://api.example.com:6443",
		}))
		require.NoError(t, setActiveCluster(ctx, host, prefix, "https://api.example.com:6443"))

		listed, err := cacheList(ctx, host, prefix)
		require.NoError(t, err)
		require.Len(t, listed, 1)
		assert.Equal(t, "https://api.example.com:6443", listed[0].Hostname)

		entry, _, err := cacheGetUser(ctx, host, prefix, "https://api.example.com:6443")
		require.NoError(t, err)
		require.NotNil(t, entry)
		assert.Equal(t, "bufconn-tok", entry.AccessToken)
	})
}
