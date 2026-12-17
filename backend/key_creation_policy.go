package backend

import (
	"fmt"
	"strings"

	"github.com/hashicorp/vault/sdk/framework"
	helpers "securosys.ch/helpers"
)

// keyCreationPolicy leaves absent or explicitly null policies unset. An explicit
// empty object continues to use the existing policy preparation logic.
func keyCreationPolicy(d *framework.FieldData, extractable bool) (*helpers.Policy, error) {
	var policy *helpers.Policy
	for _, field := range []string{"simplePolicy", "policy"} {
		value, ok := d.GetOk(field)
		if !ok {
			continue
		}
		if strings.TrimSpace(value.(string)) == "" {
			continue
		}
		if strings.TrimSpace(value.(string)) == "null" {
			policy = nil
			continue
		}
		if extractable {
			return nil, fmt.Errorf("Error on generating key: attribute 'extractable' is set to true. You cannot use policy with this attribute")
		}
		prepared, err := helpers.PreparePolicy(value.(string), field == "simplePolicy" || strings.TrimSpace(value.(string)) == "{}")
		if err != nil {
			return nil, fmt.Errorf("Error on generating key policy from '%s' attribute: %s", field, err)
		}
		policy = prepared
	}
	return policy, nil
}

// keyRotationPolicy preserves the distinction between an absent policy and {}.
func keyRotationPolicy(version helpers.KeyVersion) *helpers.Policy {
	if version.PolicyAbsent {
		return nil
	}
	return &version.Policy
}

// A key created without a policy cannot acquire one later. Empty policy objects
// can be modified; their missing ruleModify simply means no approval is required.
func keyModificationPolicy(d *framework.FieldData, version helpers.KeyVersion) (helpers.Policy, error) {
	if version.PolicyAbsent {
		return helpers.Policy{}, fmt.Errorf("cannot modify policy: key was created without a policy (null)")
	}
	policy, _ := helpers.PrepareFullPolicy("{}", true, false)
	for _, field := range []string{"simplePolicy", "policy"} {
		value, ok := d.GetOk(field)
		if !ok || strings.TrimSpace(value.(string)) == "" {
			continue
		}
		if strings.TrimSpace(value.(string)) == "null" {
			return helpers.Policy{}, fmt.Errorf("cannot modify policy to null: provide a policy object")
		}
		prepared, err := helpers.PrepareFullPolicy(value.(string), field == "simplePolicy" || strings.TrimSpace(value.(string)) == "{}", false)
		if err != nil {
			return helpers.Policy{}, fmt.Errorf("error preparing '%s': %w", field, err)
		}
		policy = prepared
	}
	return *policy, nil
}
