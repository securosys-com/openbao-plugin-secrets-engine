package helpers

import "encoding/json"

// MarshalJSON retains null policies without changing the value-based Policy API.
func (v KeyVersion) MarshalJSON() ([]byte, error) {
	type alias KeyVersion
	var policy *Policy
	if !v.PolicyAbsent {
		policy = &v.Policy
	}
	return json.Marshal(struct {
		*alias
		Policy *Policy `json:"policy"`
	}{alias: (*alias)(&v), Policy: policy})
}

// UnmarshalJSON also accepts previously stored policy objects, including {}.
func (v *KeyVersion) UnmarshalJSON(data []byte) error {
	type alias KeyVersion
	decoded := struct {
		*alias
		Policy *Policy `json:"policy"`
	}{alias: (*alias)(v)}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	v.PolicyAbsent = decoded.Policy == nil
	v.Policy = Policy{}
	if decoded.Policy != nil {
		v.Policy = *decoded.Policy
	}
	return nil
}
