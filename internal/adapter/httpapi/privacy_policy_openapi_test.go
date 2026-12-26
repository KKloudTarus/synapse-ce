package httpapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/domain/privacy"
)

// The specification is all that an operator has to write a policy from, because there is no screen for it. Its names
// and limits are those of the source-privacy floor, and its example is a policy that the server admits.
func TestPrivacyPolicySpecificationMatchesTheServer(t *testing.T) {
	raw, err := os.ReadFile("../../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	type limits struct {
		Minimum int   `yaml:"minimum"`
		Maximum int   `yaml:"maximum"`
		Enum    []any `yaml:"enum"`
	}
	var doc struct {
		Components struct {
			Schemas struct {
				Policy struct {
					Properties struct {
						Dispositions struct {
							Required      []string `yaml:"required"`
							PropertyNames struct {
								Enum []string `yaml:"enum"`
							} `yaml:"propertyNames"`
							Properties           map[string]limits `yaml:"properties"`
							AdditionalProperties struct {
								Enum []string `yaml:"enum"`
							} `yaml:"additionalProperties"`
						} `yaml:"dispositions"`
						RedactSecrets limits `yaml:"redact_secrets"`
						MaxArgLen     limits `yaml:"max_arg_len"`
						MaxArgCount   limits `yaml:"max_arg_count"`
						MaxPathLen    limits `yaml:"max_path_len"`
					} `yaml:"properties"`
				} `yaml:"PrivacyPolicy"`
				Admission struct {
					Example map[string]any `yaml:"example"`
				} `yaml:"PrivacyPolicyAdmissionRequest"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	policy := doc.Components.Schemas.Policy.Properties

	var names []string
	for _, category := range privacy.FieldCategories() {
		names = append(names, string(category))
	}
	if !slices.Equal(policy.Dispositions.PropertyNames.Enum, names) {
		t.Errorf("categories = %v, want %v", policy.Dispositions.PropertyNames.Enum, names)
	}
	dispositions := []string{string(privacy.DispositionAllow), string(privacy.DispositionRedact), string(privacy.DispositionHash), string(privacy.DispositionDrop)}
	if !slices.Equal(policy.Dispositions.AdditionalProperties.Enum, dispositions) {
		t.Errorf("dispositions = %v, want %v", policy.Dispositions.AdditionalProperties.Enum, dispositions)
	}
	env := string(privacy.CategoryProcessEnv)
	if !slices.Equal(policy.Dispositions.Required, []string{env}) || !slices.Equal(policy.Dispositions.Properties[env].Enum, []any{string(privacy.DispositionDrop)}) {
		t.Errorf("dispositions = %+v, want %s to be required and dropped", policy.Dispositions, env)
	}
	if !slices.Equal(policy.RedactSecrets.Enum, []any{true}) {
		t.Errorf("redact_secrets = %+v, want only true", policy.RedactSecrets)
	}
	accepts := func(change func(*privacy.Policy)) bool {
		p := privacy.DefaultPolicy()
		change(&p)
		return p.ValidateSourceFloor() == nil
	}
	if accepts(func(p *privacy.Policy) { p.RedactSecrets = false }) {
		t.Error("the server accepts redact_secrets: false, and the specification does not")
	}
	for _, disposition := range dispositions {
		if disposition != string(privacy.DispositionDrop) && accepts(func(p *privacy.Policy) {
			p.HashSalt = "salt"
			p.Dispositions = map[privacy.FieldCategory]privacy.FieldDisposition{privacy.CategoryProcessEnv: privacy.FieldDisposition(disposition)}
		}) {
			t.Errorf("the server accepts %s: %s, and the specification does not", env, disposition)
		}
	}
	for name, tc := range map[string]struct {
		got limits
		set func(*privacy.Policy, int)
	}{
		"max_arg_len":   {policy.MaxArgLen, func(p *privacy.Policy, n int) { p.MaxArgLen = n }},
		"max_arg_count": {policy.MaxArgCount, func(p *privacy.Policy, n int) { p.MaxArgCount = n }},
		"max_path_len":  {policy.MaxPathLen, func(p *privacy.Policy, n int) { p.MaxPathLen = n }},
	} {
		for value, want := range map[int]bool{tc.got.Minimum - 1: false, tc.got.Minimum: true, tc.got.Maximum: true, tc.got.Maximum + 1: false} {
			if got := accepts(func(p *privacy.Policy) { tc.set(p, value) }); got != want {
				t.Errorf("%s = %d: the server accepts it = %t, the specification says %t", name, value, got, want)
			}
		}
	}

	service, _ := newPrivacyPolicyHTTPService(t)
	rt := &Router{log: discardLog()}
	rt.SetPrivacyPolicyService(service)
	rec := httptest.NewRecorder()
	rt.routes().ServeHTTP(rec, privacyPolicyHumanRequest(http.MethodPost, "/api/v1/fleet/privacy-policies", "admin", "tenant-a", doc.Components.Schemas.Admission.Example))
	if rec.Code != http.StatusCreated {
		t.Fatalf("the example got %d (%s), want 201", rec.Code, rec.Body.String())
	}
}
