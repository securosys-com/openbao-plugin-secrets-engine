package backend

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/hashicorp/vault/sdk/framework"
	tsbhelpers "github.com/securosys-com/tsb-client-go/helpers"
	"securosys.ch/helpers"
)

func TestKeyCreationPolicy(t *testing.T) {
	for _, tc := range []struct {
		name        string
		raw         map[string]interface{}
		extractable bool
		wantJSON    string
		simplified  bool
		wantErr     bool
	}{
		{name: "omitted"},
		{name: "nil", raw: map[string]interface{}{"policy": nil}},
		{name: "empty string", raw: map[string]interface{}{"policy": ""}},
		{name: "null", raw: map[string]interface{}{"policy": " null "}},
		{name: "simple null", raw: map[string]interface{}{"simplePolicy": "null"}},
		{name: "extractable without policy", extractable: true},
		{name: "extractable null policy", extractable: true, raw: map[string]interface{}{"policy": "null"}},
		{name: "legacy empty simple policy", raw: map[string]interface{}{"simplePolicy": "{}"}, wantJSON: "{}", simplified: true},
		{name: "empty full policy", raw: map[string]interface{}{"policy": "{}"}, wantJSON: "{}", simplified: true},
		{name: "simple policy", raw: map[string]interface{}{"simplePolicy": `{"approver":"public-key"}`}, wantJSON: `{"approver":"public-key"}`, simplified: true},
		{name: "full policy", raw: map[string]interface{}{"policy": `{"ruleUse":{"tokens":[]},"keyStatus":{"blocked":true}}`}, wantJSON: `{"ruleUse":{"tokens":[]},"keyStatus":{"blocked":true}}`},
		{name: "full overrides simple", raw: map[string]interface{}{"simplePolicy": "{}", "policy": `{"keyStatus":{"blocked":true}}`}, wantJSON: `{"keyStatus":{"blocked":true}}`},
		{name: "null overrides simple", raw: map[string]interface{}{"simplePolicy": "{}", "policy": "null"}},
		{name: "invalid full policy", raw: map[string]interface{}{"policy": "invalid"}, wantErr: true},
		{name: "invalid simple policy", raw: map[string]interface{}{"simplePolicy": "invalid"}, wantErr: true},
		{name: "extractable full policy", extractable: true, raw: map[string]interface{}{"policy": "{}"}, wantErr: true},
		{name: "extractable simple policy", extractable: true, raw: map[string]interface{}{"simplePolicy": "{}"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &framework.FieldData{Raw: tc.raw, Schema: map[string]*framework.FieldSchema{
				"policy": {Type: framework.TypeString}, "simplePolicy": {Type: framework.TypeString},
			}}
			got, err := keyCreationPolicy(d, tc.extractable)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if tc.wantJSON == "" {
				if got != nil {
					t.Fatalf("policy = %#v, want nil", got)
				}
				if toTSBPolicyPtr(got) != nil {
					t.Fatal("adapter replaced nil policy")
				}
				return
			}
			want, err := helpers.PreparePolicy(tc.wantJSON, tc.simplified)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("policy = %#v, want %#v", got, want)
			}
			encoded, err := json.Marshal(toTSBPolicyPtr(got))
			if err != nil {
				t.Fatal(err)
			}
			expected, _ := json.Marshal(want)
			if string(encoded) != string(expected) {
				t.Fatalf("adapter policy = %s, want %s", encoded, expected)
			}
		})
	}
}

func TestKeyRotationPolicyAfterStorage(t *testing.T) {
	for _, tc := range []struct {
		name       string
		policyJSON string
		wantNil    bool
	}{
		{"null", `null`, true},
		{"empty policy from older storage", `{}`, false},
		{"full policy", `{"ruleUse":{"tokens":[]},"keyStatus":{"blocked":true}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var version helpers.KeyVersion
			if err := json.Unmarshal([]byte(`{"policy":`+tc.policyJSON+`}`), &version); err != nil {
				t.Fatal(err)
			}
			stored, err := json.Marshal(version)
			if err != nil {
				t.Fatal(err)
			}
			var restored helpers.KeyVersion
			if err := json.Unmarshal(stored, &restored); err != nil {
				t.Fatal(err)
			}
			got := keyRotationPolicy(restored)
			if (got == nil) != tc.wantNil {
				t.Fatalf("policy = %#v, wantNil %v", got, tc.wantNil)
			}
			if got != nil && !reflect.DeepEqual(*got, version.Policy) {
				t.Fatal("rotation changed policy")
			}
		})
	}
	t.Run("legacy default policy", func(t *testing.T) {
		policy, err := helpers.PreparePolicy("{}", true)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := json.Marshal(helpers.KeyVersion{Policy: *policy})
		if err != nil {
			t.Fatal(err)
		}
		var restored helpers.KeyVersion
		if err := json.Unmarshal(stored, &restored); err != nil {
			t.Fatal(err)
		}
		got := keyRotationPolicy(restored)
		if got == nil || !reflect.DeepEqual(*got, *policy) {
			t.Fatal("legacy default policy was lost")
		}
	})
}

func TestHSMPolicyRoundTripAndRotation(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"ruleUse":{"tokens":[]}}`, `{"keyStatus":{"blocked":true}}`} {
		t.Run(raw, func(t *testing.T) {
			var hsm tsbhelpers.KeyAttributes
			if err := json.Unmarshal([]byte(`{"Policy":`+raw+`}`), &hsm); err != nil {
				t.Fatal(err)
			}
			key := fromTSBKeyAttributes(hsm)
			version := helpers.KeyVersion{Policy: key.Policy, PolicyAbsent: key.PolicyAbsent}
			for i := 0; i < 2; i++ {
				stored, err := json.Marshal(version)
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(stored, &version); err != nil {
					t.Fatal(err)
				}
				entry := helpers.KeyEntry{Algorithm: "RSA", CurrentVersion: "v1", Versions: map[string]helpers.KeyVersion{"v1": version}}
				if (entry.ToResponseData()["policy"] == nil) != (raw == `null`) {
					t.Fatal("key response lost null distinction")
				}
				if (version.ToResponseData(entry)["policy"] == nil) != (raw == `null`) {
					t.Fatal("version response lost null distinction")
				}
				rotated := toTSBPolicyPtr(keyRotationPolicy(version))
				if (rotated == nil) != (raw == `null`) {
					t.Fatalf("rotation lost policy distinction: %s", stored)
				}
				if !reflect.DeepEqual(rotated, hsm.Policy) {
					t.Fatalf("rotation policy = %#v, want %#v", rotated, hsm.Policy)
				}
			}
		})
	}
}
