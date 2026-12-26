package pyreach

import (
	"fmt"
	"testing"
	"time"
)

func TestOwnersOf(t *testing.T) {
	declared := map[string]bool{"GitPython": true, "python-surprise": true, "surprise": true, "Azure_Identity": true, "ruamel.yaml": true, "Setuptools": true, "standard-imghdr": true, "other": true}
	for module, want := range map[string]struct {
		any  bool
		some string
	}{
		"git":       {false, ""},
		"other":     {false, ""},
		"Tkinter":   {true, ""},
		"yaml":      {true, ""},
		"botocore":  {true, ""},
		"tomli":     {true, ""},
		"requests":  {true, ""},
		"cv2":       {true, ""}, // of opencv-python, which is not installed
		"distutils": {true, ""},
		"imghdr":    {true, ""},
		"surprise":  {false, "python-surprise"},
		"azure":     {false, "azure-identity"},
		"ruamel":    {false, "ruamel-yaml"},
		"zope":      {true, ""}, // nothing declared is a part of it
		"unknown":   {true, ""},
	} {
		got := ownersOf([]string{module}, declared)
		if got.any != want.any || want.some != "" && !got.canOwn(want.some) {
			t.Errorf("%s: owners = %+v, want %+v", module, got, want)
		}
		if got.canOwn("other") != want.any {
			t.Errorf("%s: other can own it = %v, want %v", module, got.canOwn("other"), want.any)
		}
	}
}

func TestOwnersOfTakesLinearTime(t *testing.T) {
	declared, external := map[string]bool{}, []string{"google"}
	for i := range 100_000 {
		declared[fmt.Sprintf("google-%d", i)] = true
		external = append(external, fmt.Sprintf("module%d", i))
	}
	start := time.Now()
	if got := ownersOf(external, declared); !got.any || len(got.some) != 100_000 {
		t.Errorf("any = %v, %d owners", got.any, len(got.some))
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
}
