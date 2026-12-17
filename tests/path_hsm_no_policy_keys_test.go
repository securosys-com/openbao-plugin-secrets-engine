package tests

import (
	"context"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
	backend "securosys.ch/backend"
	testHelpers "securosys.ch/test-helpers"
)

func TestNoPolicyKeys(t *testing.T) {
	testHelpers.RequireTSBConfig(t)
	env, err := testHelpers.NewTestEnv()
	require.NoError(t, err)
	require.NoError(t, env.AddConfigRaw())
	for _, name := range []string{"test_rsa_2048_no_policy", "test_ec_secp256k1_no_policy"} {
		t.Cleanup(func() { require.NoError(t, testHelpers.TestKeyDelete(t, env.Backend, env.Storage, name)) })
	}
	require.NoError(t, env.PrepareNoPolicyTestKeysRaw())
	for _, tc := range []struct{ name, signature string }{
		{"test_rsa_2048_no_policy", "SHA256_WITH_RSA_PSS"},
		{"test_ec_secp256k1_no_policy", "SHA256_WITH_ECDSA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call := func(path string, data map[string]interface{}) *logical.Response {
				t.Helper()
				resp, err := env.Backend.HandleRequest(context.Background(), &logical.Request{Operation: logical.UpdateOperation, Path: path, Data: data, Storage: env.Storage})
				require.NoError(t, err)
				if resp != nil {
					require.False(t, resp.IsError(), "%v", resp.Data)
				}
				return resp
			}
			for _, version := range []string{"v1", "v2"} {
				t.Run(version, func(t *testing.T) {
					if version == "v2" {
						call("keys/"+tc.name+"/rotate", nil)
					}
					key, err := backend.Backend(&env.Conf).GetKey(context.Background(), env.Storage, tc.name)
					require.NoError(t, err)
					require.Equal(t, version, key.CurrentVersion)
					require.True(t, key.GetActiveVersion().PolicyAbsent)
					resp, err := env.Backend.HandleRequest(context.Background(), &logical.Request{Operation: logical.ReadOperation, Path: "keys/" + tc.name, Storage: env.Storage})
					require.NoError(t, err)
					require.Nil(t, resp.Data["policy"])
					signed := call("operation/sign/"+tc.name, map[string]interface{}{"payloadType": "UNSPECIFIED", "payload": "cGF5bG9hZA==", "signatureAlgorithm": tc.signature})
					verified := call("operation/verify/"+tc.name, map[string]interface{}{"keyVersion": version, "payloadType": "UNSPECIFIED", "payload": "cGF5bG9hZA==", "signatureAlgorithm": tc.signature, "signature": signed.Data["signature"]})
					require.Equal(t, true, verified.Data["signatureValid"])
					_, err = env.Backend.HandleRequest(context.Background(), &logical.Request{Operation: logical.UpdateOperation, Path: "keys/" + tc.name + "/modify", Data: map[string]interface{}{"policy": "{}"}, Storage: env.Storage})
					require.ErrorContains(t, err, "created without a policy")
				})
			}
		})
	}
}
