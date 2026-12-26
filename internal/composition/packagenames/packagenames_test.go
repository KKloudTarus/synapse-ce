package packagenames

import (
	"slices"
	"testing"
)

func TestOther(t *testing.T) {
	for _, tc := range []struct{ purlType, pkg, want string }{
		{"pypi", "PyYAML", "yaml"},
		{"pypi", "django-cors-headers", "cors-headers"},
		{"pypi", "djangorestframework", "rest_framework"},
		{"pypi", "awscli", "aws"},
		{"composer", "monolog/monolog", "monolog"},
		{"gem", "activesupport", "active_support"},
		{"pypi", "psycopg2-binary", "postgresql"},
		{"pypi", "pytest_asyncio", ""},
		{"npm", "eslint-plugin-react", "react"},
		{"npm", "@typescript-eslint/eslint-plugin", "@typescript-eslint"},
	} {
		if got := Other(tc.purlType, tc.pkg); !slices.Contains(got, tc.want) {
			t.Errorf("Other(%q, %q) = %q, want %q in it", tc.purlType, tc.pkg, got, tc.want)
		}
	}
	if got := Other("npm", "typescript"); len(got) != 0 {
		t.Errorf("npm names = %q, want none", got)
	}
}
