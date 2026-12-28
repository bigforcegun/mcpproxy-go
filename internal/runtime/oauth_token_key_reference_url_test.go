package runtime

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/smart-mcp-proxy/mcpproxy-go/internal/config"
	"github.com/smart-mcp-proxy/mcpproxy-go/internal/contracts"
	"github.com/smart-mcp-proxy/mcpproxy-go/internal/health"
	"github.com/smart-mcp-proxy/mcpproxy-go/internal/oauth"
)

// Issue #2292: the core client stores a server's OAuth token under its URL
// with ${env:...} references resolved. Readers outside the core client must
// build the same key, not one from the configured text.

func referenceURLServer(t *testing.T, rt *Runtime, name string) (resolvedKey, configuredKey string) {
	t.Helper()
	t.Setenv("TOKEN_KEY_TENANT", "team-a")
	sc := &config.ServerConfig{
		Name:     name,
		URL:      "https://upstream.example.invalid/${env:TOKEN_KEY_TENANT}/mcp",
		Protocol: "http",
		Enabled:  true,
	}
	resolvedKey = oauth.GenerateServerKey(name, "https://upstream.example.invalid/team-a/mcp")
	configuredKey = oauth.GenerateServerKey(name, sc.URL)
	saveLiveToken(t, rt, resolvedKey, name, "access-A", "refresh-A")
	require.NoError(t, rt.upstreamManager.AddServerConfig(name, sc))
	return resolvedKey, configuredKey
}

func TestOAuthServerKey_IsTheResolvedURLsKey(t *testing.T) {
	rt := newStaleTokenRuntime(t)
	resolved, configured := referenceURLServer(t, rt, "key-ref")
	require.NotEqual(t, resolved, configured)

	client, ok := rt.upstreamManager.GetClient("key-ref")
	require.True(t, ok)
	assert.Equal(t, resolved, client.OAuthServerKey())
	assert.Equal(t, "https://upstream.example.invalid/team-a/mcp", client.OAuthKeyURL())
	assert.Contains(t, client.GetConfig().URL, "${env:TOKEN_KEY_TENANT}", "the configured text is not rewritten")
}

// A server with no static oauth block is known to use OAuth only by its
// stored token; keyed on the configured URL the proactive refresh did not
// find it and ended with "server does not use OAuth".
func TestRefreshOAuthToken_FindsTheStoredTokenOfAURLWithAReference(t *testing.T) {
	rt := newStaleTokenRuntime(t)
	referenceURLServer(t, rt, "refresh-ref")

	err := rt.upstreamManager.RefreshOAuthToken("refresh-ref")
	require.Error(t, err, "the server is not connected, so the refresh itself cannot succeed")
	assert.NotContains(t, err.Error(), "does not use OAuth")
}

// Issue #2445: the server list looked the token up under the configured URL,
// so a signed-in, connected server was reported as "Authentication required".
func TestGetAllServers_FindsTheStoredTokenOfAURLWithAReference(t *testing.T) {
	for name, oauthBlock := range map[string]*config.OAuthConfig{
		"static oauth block": {ClientID: "static-client"},
		"autodiscovery":      nil,
	} {
		t.Run(name, func(t *testing.T) {
			rt := newStaleTokenRuntime(t)
			referenceURLServer(t, rt, "status-ref")
			client, ok := rt.upstreamManager.GetClient("status-ref")
			require.True(t, ok)
			sc := *client.GetConfig()
			sc.OAuth = oauthBlock
			markConnected(t, rt, &sc, 3)

			server := findServer(t, rt, "status-ref")
			assert.Equal(t, true, server["authenticated"])
			assert.Equal(t, string(oauth.OAuthStatusAuthenticated), server["oauth_status"])
			hs, ok := server["health"].(*contracts.HealthStatus)
			require.True(t, ok, "health is %T", server["health"])
			assert.Equal(t, health.LevelHealthy, hs.Level, hs.Summary)
			assert.Equal(t, health.ActionNone, hs.Action)
			assert.Equal(t, sc.URL, server["url"], "the resolved URL is not shown")
		})
	}
}
