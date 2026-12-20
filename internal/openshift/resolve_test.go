// Copyright 2025-2026 Oakwood Commons
// SPDX-License-Identifier: Apache-2.0

package openshift

import (
	"context"
	"encoding/json"
	"testing"

	sdkplugin "github.com/oakwood-commons/scafctl-plugin-sdk/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveCluster(t *testing.T) {
	clusters := map[string]Cluster{
		"lab":   {URL: "https://api.lab.example.com:6443", OAuthClientID: "openshift-cli-client"},
		"plain": {URL: "https://api.plain.example.com:6443"},
		// An alias whose key looks URL-ish must still win over endpoint parsing.
		"api.alias.example.com": {URL: "https://real.example.com:6443", OAuthClientID: "alias-client"},
	}

	tests := []struct {
		name        string
		hostname    string
		wantURL     string
		wantClient  string
		wantErr     bool
		errContains string
	}{
		{name: "alias hit with client", hostname: "lab", wantURL: "https://api.lab.example.com:6443", wantClient: "openshift-cli-client"},
		{name: "alias hit empty client", hostname: "plain", wantURL: "https://api.plain.example.com:6443"},
		{name: "alias key looks url still wins", hostname: "api.alias.example.com", wantURL: "https://real.example.com:6443", wantClient: "alias-client"},
		{name: "direct url with scheme", hostname: "https://api.direct.example.com:6443/", wantURL: "https://api.direct.example.com:6443"},
		{name: "bare fqdn gets https", hostname: "api.bare.example.com", wantURL: "https://api.bare.example.com"},
		{name: "host with port", hostname: "api.hostport.example.com:6443", wantURL: "https://api.hostport.example.com:6443"},
		{name: "unknown bare single label", hostname: "nope", wantErr: true, errContains: "unknown cluster"},
		{name: "empty", hostname: "   ", wantErr: true, errContains: "hostname is empty"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := &Config{Clusters: clusters}
			url, client, err := c.resolveCluster(tc.hostname)
			if tc.wantErr {
				require.Error(t, err)
				if tc.errContains != "" {
					assert.Contains(t, err.Error(), tc.errContains)
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantURL, url)
			assert.Equal(t, tc.wantClient, client)
		})
	}
}

func TestResolveClusterUnknownListsAliases(t *testing.T) {
	c := &Config{Clusters: map[string]Cluster{"zeta": {URL: "https://z"}, "alpha": {URL: "https://a"}}}
	_, _, err := c.resolveCluster("missing")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "alpha, zeta")
}

func TestResolveClusterUnknownNoAliases(t *testing.T) {
	c := &Config{}
	_, _, err := c.resolveCluster("missing")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "none")
}

func TestNormalizeEndpointRejectsHostless(t *testing.T) {
	_, err := normalizeEndpoint("https://")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing host")
}

func TestNormalizeClusterURLs(t *testing.T) {
	c := &Config{Clusters: map[string]Cluster{"a": {URL: "  https://api.a.example.com:6443/  "}}}
	c.normalize()
	assert.Equal(t, "https://api.a.example.com:6443", c.Clusters["a"].URL)
}

// TestClusterResolutionPrecedence verifies cluster resolution precedence across
// explicit per-request hostname/alias input, per-RPC handler settings
// (config.d / profile settings), configured baseline handler settings,
// OPENSHIFT_API_SERVER / KUBERNETES_API_SERVER environment variables, and the
// profile's active-cluster fallback.
func TestClusterResolutionPrecedence(t *testing.T) {
	const (
		explicitURL   = "https://api.explicit.example.com:6443"
		aliasDevURL   = "https://api.dev.example.com:6443"
		aliasProdURL  = "https://api.prod.example.com:6443"
		hostAliasURL  = "https://api.alias-target.example.com:6443"
		baseCfgURL    = "https://api.base-config.example.com:6443"
		reqCfgURL     = "https://api.request-config.example.com:6443"
		envOpenShift  = "https://api.env-openshift.example.com:6443"
		envKubernetes = "https://api.env-k8s.example.com:6443"
		activeURL     = "https://api.active.example.com:6443"
	)

	baseHandlerSettings := map[string]json.RawMessage{
		HandlerName: json.RawMessage(`{
			"apiServerUrl": "` + baseCfgURL + `",
			"clusters": {
				"dev": {"url": "` + aliasDevURL + `", "oauthClientId": "dev-client"},
				"prod": {"url": "` + aliasProdURL + `"},
				"api.alias.example.com": {"url": "` + hostAliasURL + `", "oauthClientId": "host-alias-client"}
			}
		}`),
	}

	reqHandlerSettings := map[string]json.RawMessage{
		HandlerName: json.RawMessage(`{
			"apiServerUrl": "` + reqCfgURL + `",
			"clusters": {
				"dev": {"url": "https://api.req-dev.example.com:6443", "oauthClientId": "req-dev-client"}
			}
		}`),
	}

	tests := []struct {
		name                string
		baseSettings        map[string]json.RawMessage
		requestSettings     map[string]json.RawMessage
		envOpenShift        string
		envK8s              string
		activeCluster       string
		reqHostname         string
		allowActiveFallback bool
		wantURL             string
		wantClientID        string
		wantErr             bool
		errContains         string
	}{
		{
			name:                "explicit direct url beats config, env vars, and active cluster",
			baseSettings:        baseHandlerSettings,
			envOpenShift:        envOpenShift,
			envK8s:              envKubernetes,
			activeCluster:       activeURL,
			reqHostname:         explicitURL + "/",
			allowActiveFallback: true,
			wantURL:             explicitURL,
		},
		{
			name:                "explicit alias resolves via handler config and beats apiServerUrl, env vars, and active cluster",
			baseSettings:        baseHandlerSettings,
			envOpenShift:        envOpenShift,
			envK8s:              envKubernetes,
			activeCluster:       activeURL,
			reqHostname:         "dev",
			allowActiveFallback: true,
			wantURL:             aliasDevURL,
			wantClientID:        "dev-client",
		},
		{
			name:                "explicit alias matches case-insensitively",
			baseSettings:        baseHandlerSettings,
			reqHostname:         "DEV",
			allowActiveFallback: false,
			wantURL:             aliasDevURL,
			wantClientID:        "dev-client",
		},
		{
			name:                "explicit alias resembling a hostname beats direct endpoint parsing",
			baseSettings:        baseHandlerSettings,
			reqHostname:         "api.alias.example.com",
			allowActiveFallback: false,
			wantURL:             hostAliasURL,
			wantClientID:        "host-alias-client",
		},
		{
			name:                "per-RPC config.d request settings override baseline handler config and env vars",
			baseSettings:        baseHandlerSettings,
			requestSettings:     reqHandlerSettings,
			envOpenShift:        envOpenShift,
			envK8s:              envKubernetes,
			activeCluster:       activeURL,
			allowActiveFallback: true,
			wantURL:             reqCfgURL,
		},
		{
			name:                "per-RPC config.d cluster alias overrides baseline alias",
			baseSettings:        baseHandlerSettings,
			requestSettings:     reqHandlerSettings,
			reqHostname:         "dev",
			allowActiveFallback: false,
			wantURL:             "https://api.req-dev.example.com:6443",
			wantClientID:        "req-dev-client",
		},
		{
			name:                "handler config apiServerUrl beats env vars and active cluster",
			baseSettings:        baseHandlerSettings,
			envOpenShift:        envOpenShift,
			envK8s:              envKubernetes,
			activeCluster:       activeURL,
			allowActiveFallback: true,
			wantURL:             baseCfgURL,
		},
		{
			name:                "OPENSHIFT_API_SERVER beats KUBERNETES_API_SERVER and active cluster",
			envOpenShift:        envOpenShift + "/",
			envK8s:              envKubernetes,
			activeCluster:       activeURL,
			allowActiveFallback: true,
			wantURL:             envOpenShift,
		},
		{
			name:                "KUBERNETES_API_SERVER beats active cluster when OPENSHIFT_API_SERVER is unset",
			envK8s:              envKubernetes + "/",
			activeCluster:       activeURL,
			allowActiveFallback: true,
			wantURL:             envKubernetes,
		},
		{
			name:                "active cluster fallback used when allowed and no explicit, config, or env cluster is set",
			activeCluster:       activeURL,
			allowActiveFallback: true,
			wantURL:             activeURL,
		},
		{
			name:                "active cluster fallback skipped when disallowed",
			activeCluster:       activeURL,
			allowActiveFallback: false,
			wantURL:             "",
		},
		{
			name:                "empty per-RPC request settings do not inherit baseline handler apiServerUrl",
			baseSettings:        baseHandlerSettings,
			requestSettings:     map[string]json.RawMessage{},
			envOpenShift:        envOpenShift,
			activeCluster:       activeURL,
			allowActiveFallback: true,
			wantURL:             envOpenShift,
		},
		{
			name:                "unknown bare hostname fails closed even when config, env vars, and active cluster are set",
			baseSettings:        baseHandlerSettings,
			envOpenShift:        envOpenShift,
			envK8s:              envKubernetes,
			activeCluster:       activeURL,
			reqHostname:         "unknown-alias",
			allowActiveFallback: true,
			wantErr:             true,
			errContains:         "unknown cluster",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OPENSHIFT_API_SERVER", tc.envOpenShift)
			t.Setenv("KUBERNETES_API_SERVER", tc.envK8s)

			p := &Plugin{}
			require.NoError(t, p.ConfigureAuthHandler(context.Background(), HandlerName, sdkplugin.ProviderConfig{
				Settings: tc.baseSettings,
			}))

			fake := newFakeHostService()
			ctx := hostContext(fake)
			host := newFakeHostClient(fake)
			prefix := profileKeyPrefix("")
			if tc.activeCluster != "" {
				require.NoError(t, setActiveCluster(ctx, host, prefix, tc.activeCluster))
			}
			if tc.requestSettings != nil {
				ctx = sdkplugin.WithRequestSettings(ctx, tc.requestSettings)
			}

			cfg, err := p.effectiveConfig(ctx, 0)
			require.NoError(t, err)

			gotURL, gotClientID, err := resolveTargetCluster(ctx, cfg, host, prefix, tc.reqHostname, tc.allowActiveFallback)
			if tc.wantErr {
				require.Error(t, err)
				if tc.errContains != "" {
					assert.Contains(t, err.Error(), tc.errContains)
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantURL, gotURL)
			assert.Equal(t, tc.wantClientID, gotClientID)
		})
	}
}
