package integrationTests

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	integrationClient "securosys.ch/integration/client"
	testHelpers "securosys.ch/test-helpers"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIntegrationCleanupLifecycle(t *testing.T) {
	// This is an orphan: the HSM key survived while Vault's metadata did not.
	const label = "integrationTestKeyRSA_v1"
	const name = "integration_test_key_rsa"
	hsm := map[string]bool{label: true, "application_key_v1": true, "integrationTestKeyRSA_backup_v1": true}
	vaultKeys := map[string]bool{"customer_key": true}
	deletions := 0
	cleaner := integrationKeyCleaner{
		listHSM: func(context.Context) ([]string, error) {
			var labels []string
			for key := range hsm {
				labels = append(labels, key)
			}
			return labels, nil
		},
		deleteHSM: func(_ context.Context, key string) error { deletions++; delete(hsm, key); return nil },
		listVault: func(context.Context) ([]string, error) {
			var names []string
			for key := range vaultKeys {
				names = append(names, key)
			}
			return names, nil
		},
		deleteVault: func(_ context.Context, key string) error { delete(vaultKeys, key); return nil },
	}
	t.Run("integration group", func(t *testing.T) {
		prepareIntegrationKeyLifecycle(t, cleaner)
		require.False(t, hsm[label], "orphan must be gone before key creation")
		require.Equal(t, 1, deletions)
		hsm[label] = true
		hsm["integrationTestKeyRSA_v2"] = true
		vaultKeys[name] = true
		for _, subtest := range []string{"create", "sign", "rotate", "verify"} {
			t.Run(subtest, func(t *testing.T) {
				require.True(t, hsm[label], "key must survive between subtests")
				require.True(t, vaultKeys[name])
				require.Equal(t, 1, deletions, "no automatic cleanup during subtests")
			})
		}
	})
	require.False(t, hsm[label])
	require.False(t, hsm["integrationTestKeyRSA_v2"])
	require.False(t, vaultKeys[name])
	require.Equal(t, 3, deletions)
	require.True(t, vaultKeys["customer_key"])
	require.True(t, hsm["application_key_v1"])
	require.True(t, hsm["integrationTestKeyRSA_backup_v1"])
}

func TestIntegrationCleanupReportsDeletionFailures(t *testing.T) {
	cleaner := integrationKeyCleaner{
		listHSM:     func(context.Context) ([]string, error) { return []string{"integrationTestKeyRSA_v2"}, nil },
		listVault:   func(context.Context) ([]string, error) { return nil, nil },
		deleteVault: func(context.Context, string) error { return errors.New("must not delete missing metadata") },
		deleteHSM:   func(context.Context, string) error { return errors.New("HSM delete rejected") },
	}
	err := cleaner.cleanup(context.Background())
	require.ErrorContains(t, err, "HSM delete rejected")
	require.ErrorContains(t, err, "integration key still exists on HSM: integrationTestKeyRSA_v2")
}

func TestIntegrationCleanupStopsWhenHSMCannotBeListed(t *testing.T) {
	cleaner := integrationKeyCleaner{
		listHSM: func(context.Context) ([]string, error) { return nil, errors.New("TSB unavailable") },
		listVault: func(context.Context) ([]string, error) {
			t.Fatal("must not change metadata when HSM is unavailable")
			return nil, nil
		},
	}
	require.ErrorContains(t, cleaner.cleanup(context.Background()), "TSB unavailable")
}

func TestIntegrationCleanupMatchesOnlyExactFixtures(t *testing.T) {
	for _, label := range []string{"integrationTestKeyRSA", "integrationTestKeyRSA_v1", "integrationTestKeyRSA_v27", "unwraped_key_test_v1"} {
		require.True(t, isIntegrationHSMKey(label), label)
	}
	for _, label := range []string{"customer_key_v1", "integrationTestKeyRSA_backup_v1", "integrationTestKeyRSA_v", "integrationTestKeyRSA_v-1", "integrationTestKeyRSA_v1_backup", "other_integrationTestKeyRSA_v1"} {
		require.False(t, isIntegrationHSMKey(label), label)
	}
}

// Catch new fixtures omitted from the cleanup manifest before they leak keys.
func TestIntegrationCleanupCoversFixtureLabels(t *testing.T) {
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	count := 0
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), "_test.go") || strings.HasPrefix(entry.Name(), "cleanup") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), nil, 0)
		require.NoError(t, err)
		ast.Inspect(file, func(node ast.Node) bool {
			pair, ok := node.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			key, ok := pair.Key.(*ast.BasicLit)
			if !ok || key.Value != `"keyLabel"` {
				return true
			}
			value, ok := pair.Value.(*ast.BasicLit)
			if !ok {
				t.Errorf("dynamic key label in %s needs an explicit cleanup rule", entry.Name())
				return true
			}
			label, err := strconv.Unquote(value.Value)
			require.NoError(t, err)
			count++
			require.True(t, isIntegrationHSMKey(label+"_v1"), fmt.Sprintf("missing cleanup for %s in %s", label, entry.Name()))
			return true
		})
	}
	require.Greater(t, count, 0)
}

func TestIntegrationCleanupHTTPOrphanAndPassword(t *testing.T) {
	for _, tc := range []struct {
		name        string
		emptyStatus int
		registered  bool
	}{
		{"empty list", http.StatusOK, false},
		{"empty list 404", http.StatusNotFound, false},
		{"registered metadata", http.StatusOK, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const label = "integrationTestKeyRSA_v2"
			present := true
			deleteAttempts := 0
			hsmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/v1/key":
					w.Header().Set("Content-Type", "application/json")
					labels := []string{"customer_key_v1"}
					if present {
						labels = append(labels, label)
					}
					require.NoError(t, json.NewEncoder(w).Encode(labels))
				case r.Method == http.MethodPost && r.URL.Path == "/v1/key/deleteKey":
					var body struct {
						Label    string   `json:"label"`
						Password []string `json:"password"`
					}
					require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
					require.Equal(t, label, body.Label)
					deleteAttempts++
					if strings.Join(body.Password, "") != "test" {
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(`{"errorCode":600,"message":"password mismatch","reason":"res.error.password.mismatch"}`))
						return
					}
					present = false
					_, _ = w.Write([]byte(`{}`))
				default:
					t.Errorf("unexpected HSM request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(500)
				}
			}))
			defer hsmServer.Close()
			metadataPresent := tc.registered
			metadataDeletes := 0
			keyReads := 0
			listRequests := 0
			vaultServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet && r.URL.Query().Get("list") == "true" && strings.HasSuffix(r.URL.Path, "/keys/") {
					listRequests++
					if tc.emptyStatus == http.StatusNotFound {
						w.WriteHeader(tc.emptyStatus)
						_, _ = w.Write([]byte(`{"errors":[]}`))
						return
					}
					names := []string{"customer_key"}
					if metadataPresent {
						names = append(names, "integration_test_key_rsa")
					}
					if !tc.registered {
						names = []string{}
					}
					require.NoError(t, json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{"keys": names}}))
					return
				}
				if r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/keys/integration_test_key_rsa") && metadataPresent {
					require.Equal(t, "false", r.URL.Query().Get("removeFromHSM"))
					metadataPresent = false
					metadataDeletes++
					w.WriteHeader(http.StatusNoContent)
					return
				}
				// The real plugin returns 500 for missing metadata, rather than 404.
				// Cleanup must never read missing keys, nor delete missing metadata.
				keyReads++
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"errors":["Key with name integration_test_key_rsa not exists"]}`))
			}))
			defer vaultServer.Close()
			originalConfig := testHelpers.ConfigParams
			originalVault := integrationClient.VaultConfig
			t.Cleanup(func() { testHelpers.ConfigParams = originalConfig; integrationClient.VaultConfig = originalVault })
			testHelpers.ConfigParams = map[string]interface{}{"restapi": hsmServer.URL, "auth": "NONE"}
			address, err := url.Parse(vaultServer.URL)
			require.NoError(t, err)
			port, err := strconv.Atoi(address.Port())
			require.NoError(t, err)
			integrationClient.VaultConfig.Url = "http://" + address.Hostname()
			integrationClient.VaultConfig.Port = port
			cleaner, err := newIntegrationKeyCleaner()
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			require.NoError(t, cleaner.cleanup(ctx))
			require.False(t, present)
			require.False(t, metadataPresent)
			if tc.registered {
				require.Equal(t, 1, metadataDeletes)
			} else {
				require.Zero(t, metadataDeletes)
			}
			require.Equal(t, 2, deleteAttempts)
			require.Zero(t, keyReads)
			require.Equal(t, 2, listRequests)
		})
	}
}

func TestIntegrationCleanupReportsRemainingMetadata(t *testing.T) {
	cleaner := integrationKeyCleaner{
		listHSM:     func(context.Context) ([]string, error) { return nil, nil },
		listVault:   func(context.Context) ([]string, error) { return []string{"integration_test_key_rsa"}, nil },
		deleteVault: func(context.Context, string) error { return nil },
	}
	require.ErrorContains(t, cleaner.cleanup(context.Background()), "integration key still registered in Vault/OpenBao: integration_test_key_rsa")
}

func TestIntegrationCleanupStopsWhenVaultCannotBeListed(t *testing.T) {
	cleaner := integrationKeyCleaner{
		listHSM:   func(context.Context) ([]string, error) { return []string{"integrationTestKeyRSA_v1"}, nil },
		listVault: func(context.Context) ([]string, error) { return nil, errors.New("permission denied") },
		deleteHSM: func(context.Context, string) error { t.Fatal("must not delete keys after a list failure"); return nil },
	}
	require.ErrorContains(t, cleaner.cleanup(context.Background()), "permission denied")
}
