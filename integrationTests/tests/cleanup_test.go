/*
Copyright (c) 2026 Securosys SA, authors: Tomasz Madej

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

The above copyright notice and this permission notice shall be included
in all copies or substantial portions of the Software.
*/
package integrationTests

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault-client-go"
	"securosys.ch/backend"
	helpers "securosys.ch/helpers"
	integrationClient "securosys.ch/integration/client"
	testHelpers "securosys.ch/test-helpers"
)

var integrationTestKeyNames = []string{
	"integration_test_camellia_key",
	"integration_test_chacha20_key",
	"integration_test_key_aes",
	"integration_test_key_aes_128",
	"integration_test_key_aes_192",
	"integration_test_key_aes_256",
	"integration_test_key_aes_name",
	"integration_test_key_aes_wrap",
	"integration_test_key_bls",
	"integration_test_key_bls_wrap",
	"integration_test_key_camellia",
	"integration_test_key_chacha20",
	"integration_test_key_dsa",
	"integration_test_key_dsa_1024",
	"integration_test_key_dsa_2048",
	"integration_test_key_dsa_wrap",
	"integration_test_key_ec",
	"integration_test_key_ec_name",
	"integration_test_key_ec_prime256v1",
	"integration_test_key_ec_secp256k1",
	"integration_test_key_ec_secp384r1",
	"integration_test_key_ec_wrap",
	"integration_test_key_ed",
	"integration_test_key_ed_ed25519",
	"integration_test_key_ed_name",
	"integration_test_key_ed_wrap",
	"integration_test_key_rsa",
	"integration_test_key_rsa_2048",
	"integration_test_key_rsa_3072",
	"integration_test_key_rsa_4096",
	"integration_test_key_rsa_name",
	"integration_test_key_rsa_wrap",
	"integration_test_smart_key_rsa",
	"integration_test_tdea_key",
	"unwraped_key_test",
}

// These exact labels belong to this integration suite. Do not match a broad
// prefix: the TSB may also contain keys belonging to other applications.
var integrationTestHSMKeyLabels = []string{
	"integrationTestKeyAES",
	"integrationTestKeyAES128Name",
	"integrationTestKeyAES256Name",
	"integrationTestKeyAESWrapTest",
	"integrationTestKeyAES_128",
	"integrationTestKeyAES_192",
	"integrationTestKeyAES_256",
	"integrationTestKeyBLS",
	"integrationTestKeyBLSWrapTest",
	"integrationTestKeyCAMELLIA",
	"integrationTestKeyCHACHA20",
	"integrationTestKeyCHACHA20POLY1305Name",
	"integrationTestKeyDSA",
	"integrationTestKeyDSAWrapTest",
	"integrationTestKeyDSA_1024",
	"integrationTestKeyDSA_2048",
	"integrationTestKeyECDSAP256Name",
	"integrationTestKeyECDSAP384Name",
	"integrationTestKeyECDSAP521Name",
	"integrationTestKeyEC_prime256v1",
	"integrationTestKeyEC_prime256v1WrapTest",
	"integrationTestKeyEC_secp256k1",
	"integrationTestKeyEC_secp384r1",
	"integrationTestKeyED25519Name",
	"integrationTestKeyED_ed25519",
	"integrationTestKeyED_ed25519WrapTest",
	"integrationTestKeyRSA",
	"integrationTestKeyRSAName2048",
	"integrationTestKeyRSAName3072",
	"integrationTestKeyRSAName4096",
	"integrationTestKeyRSAWrapTest",
	"integrationTestKeyRSA_2048",
	"integrationTestKeyRSA_3072",
	"integrationTestKeyRSA_4096",
	"integrationTestKeySmartRSA",
	"integrationTestKeyTDEA",
	"unwraped_key_test",
}

func isIntegrationHSMKey(label string) bool {
	for _, base := range integrationTestHSMKeyLabels {
		if label == base {
			return true
		}
		suffix, ok := strings.CutPrefix(label, base+"_v")
		if !ok || suffix == "" {
			continue
		}
		valid := true
		for _, digit := range suffix {
			if digit < '0' || digit > '9' {
				valid = false
				break
			}
		}
		if valid {
			return true
		}
	}
	return false
}

// The callbacks keep lifecycle regression tests independent of real HSM keys.
type integrationKeyCleaner struct {
	listVault   func(context.Context) ([]string, error)
	deleteVault func(context.Context, string) error
	listHSM     func(context.Context) ([]string, error)
	deleteHSM   func(context.Context, string) error
}

func (c integrationKeyCleaner) cleanup(ctx context.Context) error {
	labels, err := c.listHSM(ctx)
	if err != nil {
		return fmt.Errorf("list HSM keys before cleanup: %w", err)
	}
	names, err := c.listVault(ctx)
	if err != nil {
		return fmt.Errorf("list Vault/OpenBao keys before cleanup: %w", err)
	}
	fixtures := make(map[string]bool, len(integrationTestKeyNames))
	for _, name := range integrationTestKeyNames {
		fixtures[name] = true
	}
	var cleanupErrors []error
	for _, name := range names {
		if !fixtures[name] {
			continue
		}
		if err = c.deleteVault(ctx, name); err != nil {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("delete Vault/OpenBao key %s: %w", name, err))
		}
	}
	remainingNames, err := c.listVault(ctx)
	if err != nil {
		cleanupErrors = append(cleanupErrors, fmt.Errorf("verify Vault/OpenBao cleanup: %w", err))
	} else {
		for _, name := range remainingNames {
			if fixtures[name] {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("integration key still registered in Vault/OpenBao: %s", name))
			}
		}
	}
	for _, label := range labels {
		if !isIntegrationHSMKey(label) {
			continue
		}
		if err = c.deleteHSM(ctx, label); err != nil {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("delete HSM key %s: %w", label, err))
		}
	}
	remaining, err := c.listHSM(ctx)
	if err != nil {
		cleanupErrors = append(cleanupErrors, fmt.Errorf("verify HSM cleanup: %w", err))
	} else {
		for _, label := range remaining {
			if isIntegrationHSMKey(label) {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("integration key still exists on HSM: %s", label))
			}
		}
	}
	return errors.Join(cleanupErrors...)
}

func newIntegrationKeyCleaner() (integrationKeyCleaner, error) {
	encoded, err := json.Marshal(testHelpers.ConfigParams)
	if err != nil {
		return integrationKeyCleaner{}, err
	}
	var config helpers.SecurosysConfig
	if err = json.Unmarshal(encoded, &config); err != nil {
		return integrationKeyCleaner{}, err
	}
	hsm, err := backend.NewTSBClient(&config)
	if err != nil {
		return integrationKeyCleaner{}, err
	}
	client := integrationClient.InitVaultClient()
	return integrationKeyCleaner{
		listVault: func(ctx context.Context) ([]string, error) {
			// Reading an absent key returns HTTP 500 in this plugin. List metadata
			// instead, so an empty mount does not trigger retries for every fixture.
			resp, err := client.List(ctx, integrationClient.VaultConfig.SecretsEnginePath+"/keys/")
			if vault.IsErrorStatus(err, http.StatusNotFound) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			if resp == nil {
				return nil, fmt.Errorf("missing key list response")
			}
			encoded, err := json.Marshal(resp.Data["keys"])
			if err != nil {
				return nil, err
			}
			var names []string
			if err = json.Unmarshal(encoded, &names); err != nil {
				return nil, fmt.Errorf("invalid key list: %w", err)
			}
			return names, nil
		},
		// HSM deletion is handled below, with verification and error reporting,
		// including orphaned keys that have no Vault/OpenBao metadata.
		deleteVault: func(ctx context.Context, name string) error {
			_, err := client.Delete(ctx, integrationClient.VaultConfig.SecretsEnginePath+"/keys/"+name, vault.WithQueryParameters(url.Values{"removeFromHSM": {"false"}}))
			return err
		},
		listHSM: hsm.SecurosysClient.GetKeys,
		deleteHSM: func(ctx context.Context, label string) error {
			err := hsm.SecurosysClient.RemoveKey(ctx, label)
			if err != nil && strings.Contains(strings.ToLower(err.Error()), "password") {
				// Password-change cases in this suite use the literal test password.
				return hsm.SecurosysClient.RemoveKey(ctx, label, "test")
			}
			return err
		},
	}, nil
}

// Call once at the top-level test group: never between its subtests.
func cleanupIntegrationKeysForTest(t *testing.T) {
	t.Helper()
	testHelpers.RequireTSBConfig(t)
	cleaner, err := newIntegrationKeyCleaner()
	if err != nil {
		t.Fatalf("initialize integration key cleanup: %v", err)
	}
	prepareIntegrationKeyLifecycle(t, cleaner)
}

func prepareIntegrationKeyLifecycle(t *testing.T, cleaner integrationKeyCleaner) {
	t.Helper()
	cleanup := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		return cleaner.cleanup(ctx)
	}
	t.Cleanup(func() {
		if err := cleanup(); err != nil {
			t.Errorf("integration key cleanup after test group: %v", err)
		}
	})
	if err := cleanup(); err != nil {
		t.Fatalf("integration key cleanup before test group: %v", err)
	}
}
