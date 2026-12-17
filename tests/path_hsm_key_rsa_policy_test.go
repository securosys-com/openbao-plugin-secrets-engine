package tests

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
	backend "securosys.ch/backend"
	testHelpers "securosys.ch/test-helpers"
)

// Exercise each policy state on real RSA keys, including after rotation.
func TestRSAKeyPolicyVariants(t *testing.T) {
	testHelpers.RequireTSBConfig(t)
	env, err := testHelpers.NewTestEnv()
	require.NoError(t, err)
	require.NoError(t, env.AddConfigRaw())
	for _, tc := range []struct {
		name, field, value string
		absent             bool
	}{
		{name: "omitted", absent: true},
		{name: "null", field: "policy", value: "null", absent: true},
		{name: "empty", field: "policy", value: "{}"},
		{name: "legacy", field: "simplePolicy", value: "{}"},
		{name: "full", field: "policy", value: `{"ruleUse":{"tokens":[{"name":"main","timelock":0,"timeout":0,"groups":null}]},"ruleBlock":{"tokens":[{"name":"main","timelock":0,"timeout":0,"groups":null}]},"ruleUnblock":{"tokens":[{"name":"main","timelock":0,"timeout":0,"groups":null}]},"ruleModify":{"tokens":[{"name":"main","timelock":0,"timeout":0,"groups":null}]},"keyStatus":{"blocked":false}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := "rsa_policy_" + tc.name
			data := map[string]interface{}{"keyLabel": fmt.Sprintf("TEST_RSA_POLICY_%s_%d", tc.name, time.Now().UnixNano()), "keySize": 2048, "attributes": `{"decrypt":true,"sign":true,"unwrap":true,"sensitive":true,"extractable":false,"modifiable":true,"destroyable":true}`}
			if tc.absent {
				data["attributes"] = `{"decrypt":true,"sign":true,"unwrap":true,"derive":false,"sensitive":true,"extractable":true,"modifiable":true,"copyable":false,"destroyable":true}`
			}
			if tc.field != "" {
				data[tc.field] = tc.value
			}
			require.NoError(t, testHelpers.TestKeyCreate(t, env.Backend, env.Storage, data, name, "rsa"))
			call := func(t *testing.T, path string, data map[string]interface{}) *logical.Response {
				t.Helper()
				resp, err := env.Backend.HandleRequest(context.Background(), &logical.Request{Operation: logical.UpdateOperation, Path: path, Data: data, Storage: env.Storage})
				require.NoError(t, err)
				if resp != nil {
					require.False(t, resp.IsError(), "%v", resp.Data)
				}
				return resp
			}
			read := func(t *testing.T) {
				t.Helper()
				key, err := backend.Backend(&env.Conf).GetKey(context.Background(), env.Storage, name)
				require.NoError(t, err)
				require.Equal(t, tc.absent, key.GetActiveVersion().PolicyAbsent)
				resp, err := env.Backend.HandleRequest(context.Background(), &logical.Request{Operation: logical.ReadOperation, Path: "keys/" + name, Storage: env.Storage})
				require.NoError(t, err)
				require.Equal(t, tc.absent, resp.Data["policy"] == nil)
			}
			aesName := name + "_aes"
			require.NoError(t, testHelpers.TestKeyCreate(t, env.Backend, env.Storage, map[string]interface{}{
				"keyLabel": fmt.Sprintf("TEST_RSA_POLICY_AES_%s_%d", tc.name, time.Now().UnixNano()),
				"keySize":  256, "attributes": `{"decrypt":true,"sign":true,"unwrap":true,"derive":false,"sensitive":false,"extractable":true,"modifiable":true,"copyable":false,"destroyable":true}`,
			}, aesName, "aes"))
			for _, phase := range []string{"created", "rotated"} {
				t.Run(phase, func(t *testing.T) {
					if phase == "rotated" {
						call(t, "keys/"+name+"/rotate", nil)
					}
					read(t)
					version := "v1"
					if phase == "rotated" {
						version = "v2"
					}
					for _, cipher := range []string{"RSA", "RSA_PADDING_OAEP_WITH_SHA256", "RSA_PADDING_OAEP_WITH_SHA512"} {
						t.Run(cipher, func(t *testing.T) {
							encrypted := call(t, "operation/encrypt/"+name, map[string]interface{}{"cipherAlgorithm": cipher, "payload": "cGF5bG9hZA=="})
							decrypted := call(t, "operation/decrypt/"+name, map[string]interface{}{"keyVersion": version, "cipherAlgorithm": cipher, "encryptedPayload": encrypted.Data["encryptedPayload"]})
							require.Equal(t, "cGF5bG9hZA==", decrypted.Data["payload"])
						})
					}
					for _, method := range []string{"AES_WRAP_RSA", "AES_WRAP_PAD_RSA"} {
						t.Run(method, func(t *testing.T) {
							if !tc.absent {
								_, err := env.Backend.HandleRequest(context.Background(), &logical.Request{Operation: logical.UpdateOperation, Path: "operation/wrap/" + name + "/" + aesName, Data: map[string]interface{}{"wrapMethod": method}, Storage: env.Storage})
								require.ErrorContains(t, err, "res.error.operation.forbidden.for.key")
								return
							}
							wrapped := call(t, "operation/wrap/"+name+"/"+aesName, map[string]interface{}{"wrapMethod": method})
							unwrappedName := name + "_unwrapped_" + phase + "_" + method
							t.Cleanup(func() { require.NoError(t, testHelpers.TestKeyDelete(t, env.Backend, env.Storage, unwrappedName)) })
							call(t, "operation/unwrap/"+unwrappedName+"/"+aesName, map[string]interface{}{
								"keyVersion": "v1", "keyLabel": fmt.Sprintf("TEST_RSA_POLICY_UNWRAP_%d", time.Now().UnixNano()),
								"wrappedKey": wrapped.Data["wrappedKey"], "wrapMethod": method,
								"attributes": `{"decrypt":true,"sign":true,"unwrap":true,"derive":false,"sensitive":true,"extractable":false,"modifiable":true,"destroyable":true}`,
							})
						})
					}
					for _, algorithm := range []string{"SHA256_WITH_RSA_PSS", "SHA384_WITH_RSA_PSS", "SHA512_WITH_RSA_PSS", "SHA256_WITH_RSA"} {
						t.Run(algorithm, func(t *testing.T) {
							signed := call(t, "operation/sign/"+name, map[string]interface{}{"payloadType": "UNSPECIFIED", "payload": "cGF5bG9hZA==", "signatureAlgorithm": algorithm})
							verified := call(t, "operation/verify/"+name, map[string]interface{}{"keyVersion": version, "payloadType": "UNSPECIFIED", "payload": "cGF5bG9hZA==", "signatureAlgorithm": algorithm, "signature": signed.Data["signature"]})
							require.Equal(t, true, verified.Data["signatureValid"])
						})
					}
				})
			}
			t.Run("modify", func(t *testing.T) {
				resp, err := env.Backend.HandleRequest(context.Background(), &logical.Request{Operation: logical.UpdateOperation, Path: "keys/" + name + "/modify", Data: map[string]interface{}{"policy": "{}"}, Storage: env.Storage})
				if tc.absent {
					require.ErrorContains(t, err, "created without a policy")
				} else {
					require.NoError(t, err)
					if resp != nil {
						require.False(t, resp.IsError(), "%v", resp.Data)
					}
				}
				read(t)
			})
		})
	}
}
