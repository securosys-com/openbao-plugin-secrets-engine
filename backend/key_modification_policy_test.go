package backend

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"securosys.ch/helpers"
)

func TestKeyModificationPolicyStates(t *testing.T) {
	for _, current := range []string{`null`, `{}`, `{"ruleModify":{"tokens":[]}}`} {
		for _, field := range []string{"policy", "simplePolicy"} {
			for _, target := range []string{`{}`, `{"ruleUse":{"tokens":[]}}`, `null`} {
				t.Run(current+"/"+field+"/"+target, func(t *testing.T) {
					var version helpers.KeyVersion
					if err := json.Unmarshal([]byte(`{"policy":`+current+`}`), &version); err != nil {
						t.Fatal(err)
					}
					d := &framework.FieldData{Raw: map[string]interface{}{field: target}, Schema: map[string]*framework.FieldSchema{field: {Type: framework.TypeString}}}
					got, err := keyModificationPolicy(d, version)
					wantErr := current == `null` || target == `null` || (field == "simplePolicy" && target != `{}`)
					if (err != nil) != wantErr {
						t.Fatalf("error = %v, wantErr %v", err, wantErr)
					}
					if wantErr {
						return
					}
					want, err := helpers.PrepareFullPolicy(target, field == "simplePolicy" || target == `{}`, false)
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(got, *want) {
						t.Fatalf("policy = %#v, want %#v", got, *want)
					}
				})
			}
		}
	}
}

func TestModifyRejectsNullPolicyBeforeHSM(t *testing.T) {
	b := Backend(&logical.BackendConfig{})
	for _, async := range []bool{false, true} {
		t.Run(map[bool]string{false: "sync", true: "async"}[async], func(t *testing.T) {
			ctx := context.Background()
			storage := &logical.InmemStorage{}
			entry := &helpers.KeyEntry{CurrentVersion: "v1", Versions: map[string]helpers.KeyVersion{"v1": {PolicyAbsent: true}}}
			if err := SetKey(ctx, storage, "test", entry); err != nil {
				t.Fatal(err)
			}
			d := &framework.FieldData{Raw: map[string]interface{}{"name": "test", "policy": "{}"}, Schema: map[string]*framework.FieldSchema{"name": {Type: framework.TypeString}, "policy": {Type: framework.TypeString}, "password": {Type: framework.TypeString}}}
			req := &logical.Request{Storage: storage}
			handler := b.pathKeysModifyWrite
			if async {
				handler = b.pathKeysAsyncModifyWrite
			}
			_, err := handler(ctx, req, d)
			if err == nil || !strings.Contains(err.Error(), "created without a policy") {
				t.Fatalf("error = %v", err)
			}
			restored, err := b.GetKey(ctx, storage, "test")
			if err != nil {
				t.Fatal(err)
			}
			if !restored.GetActiveVersion().PolicyAbsent {
				t.Fatal("modify changed null policy")
			}
		})
	}
}

type unavailableConfigStorage struct{ logical.InmemStorage }

func (s *unavailableConfigStorage) Get(ctx context.Context, key string) (*logical.StorageEntry, error) {
	if key == "config" {
		return nil, fmt.Errorf("config unavailable in test")
	}
	return s.InmemStorage.Get(ctx, key)
}

func TestModifyEmptyPolicyReachesClientWithoutPanic(t *testing.T) {
	ctx := context.Background()
	storage := &unavailableConfigStorage{}
	b := Backend(&logical.BackendConfig{})
	entry := &helpers.KeyEntry{CurrentVersion: "v1", Versions: map[string]helpers.KeyVersion{"v1": {}}}
	if err := SetKey(ctx, storage, "test", entry); err != nil {
		t.Fatal(err)
	}
	d := &framework.FieldData{Raw: map[string]interface{}{"name": "test", "policy": "{}"}, Schema: map[string]*framework.FieldSchema{"name": {Type: framework.TypeString}, "policy": {Type: framework.TypeString}, "simplePolicy": {Type: framework.TypeString}, "password": {Type: framework.TypeString}}}
	_, err := b.pathKeysModifyWrite(ctx, &logical.Request{Storage: storage}, d)
	if err == nil || err.Error() != "config unavailable in test" {
		t.Fatalf("empty policy did not reach client setup: %v", err)
	}
}
