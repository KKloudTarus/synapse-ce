package licensetext

import (
	"reflect"
	"strings"
	"testing"
)

// Standard redistributable grant texts, with original scope headings in the controls below.
const zeroBSD = `Permission to use, copy, modify, and/or distribute this software for any purpose
with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND
FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS
OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER
TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF
THIS SOFTWARE.`

const apache = `Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.`

func TestGrantsScopedSections(t *testing.T) {
	a := "Files: lib/*\nFiles: app/*\n\n" + zeroBSD
	b := "Files: tools/*\n\n" + apache
	c := "Files: other/*\n\n" + zeroBSD
	for _, text := range []string{a + "\n\n" + b + "\n\n" + c, c + "\n\n" + b + "\n\n" + a + "\n\n" + a, b + "\n\n" + a + "\n\n" + c + "\n\n" + b} {
		data := strings.ReplaceAll(text, "\n", "\r\n")
		lines := strings.Split(text, "\n")
		got := Grants([]byte(data), 0)
		want := map[string]struct{ id, section string }{
			"lib/* app/*": {"0BSD", a},
			"tools/*":     {"Apache-2.0", b},
			"other/*":     {"0BSD", c},
		}
		if len(got) != len(want) {
			t.Fatalf("grants = %+v", got)
		}
		for _, g := range got {
			w, ok := want[g.Scope]
			if !ok || g.SPDXID != w.id || g.Ambiguous || g.Expression != "" || g.Confidence < DefaultMinConfidence || g.Confidence > 100 {
				t.Fatalf("unexpected grant %+v", g)
			}
			if evidence := strings.Join(lines[g.StartLine-1:g.EndLine], "\n"); evidence != w.section {
				t.Fatalf("%+v cites %q", g, evidence)
			}
			delete(want, g.Scope)
		}
	}
}

func TestGrantsExplicitDeclarations(t *testing.T) {
	const choice = "MIT OR Apache-2.0"
	const exception = "GPL-2.0-only WITH Classpath-exception-2.0"
	for _, tc := range []struct {
		name, data string
		expected   []Grant
	}{
		{"choice", "Files: core/*\nSPDX-License-Identifier: " + choice, []Grant{
			{SPDXID: "MIT", Scope: "core/*", Expression: choice, StartLine: 1, EndLine: 2, Confidence: 100},
			{SPDXID: "Apache-2.0", Scope: "core/*", Expression: choice, StartLine: 1, EndLine: 2, Confidence: 100},
		}},
		{"prose choice", "This software is licensed under either MIT or Apache-2.0, at your option.", []Grant{
			{SPDXID: "MIT", Expression: choice, StartLine: 1, EndLine: 1, Confidence: 100},
			{SPDXID: "Apache-2.0", Expression: choice, StartLine: 1, EndLine: 1, Confidence: 100},
		}},
		{"exception", "SPDX-License-Identifier: " + exception, []Grant{
			{SPDXID: "GPL-2.0-only", Expression: exception, StartLine: 1, EndLine: 1, Confidence: 100},
		}},
		{"same scope", "Files: lib/*\nSPDX-License-Identifier: MIT\nSPDX-License-Identifier: Apache-2.0", []Grant{
			{SPDXID: "MIT", Scope: "lib/*", StartLine: 1, EndLine: 2, Confidence: 100, Ambiguous: true},
			{SPDXID: "Apache-2.0", Scope: "lib/*", StartLine: 1, EndLine: 3, Confidence: 100, Ambiguous: true},
		}},
		{"independent", "Files: app.c\nSPDX-License-Identifier: MIT\nFiles: helper.c\nSPDX-License-Identifier: Apache-2.0", []Grant{
			{SPDXID: "MIT", Scope: "app.c", StartLine: 1, EndLine: 2, Confidence: 100},
			{SPDXID: "Apache-2.0", Scope: "helper.c", StartLine: 3, EndLine: 4, Confidence: 100},
		}},
		{"repeated scoped choice", "Files: core/*\nSPDX-License-Identifier: " + choice + "\n\nSPDX-License-Identifier: " + choice, []Grant{
			{SPDXID: "MIT", Scope: "core/*", Expression: choice, StartLine: 1, EndLine: 2, Confidence: 100},
			{SPDXID: "Apache-2.0", Scope: "core/*", Expression: choice, StartLine: 1, EndLine: 2, Confidence: 100},
		}},
		{"conjunction", "SPDX-License-Identifier: MIT AND Apache-2.0", []Grant{
			{SPDXID: "MIT", Expression: "MIT AND Apache-2.0", StartLine: 1, EndLine: 1, Confidence: 100},
			{SPDXID: "Apache-2.0", Expression: "MIT AND Apache-2.0", StartLine: 1, EndLine: 1, Confidence: 100},
		}},
		{"repeat paragraph", "SPDX-License-Identifier: MIT\n\nSPDX-License-Identifier: MIT", []Grant{
			{SPDXID: "MIT", StartLine: 1, EndLine: 1, Confidence: 100},
		}},
		{"example", "Example SPDX-License-Identifier: MIT OR Apache-2.0", nil},
		{"unknown", "SPDX-License-Identifier: Made-Up-1.0", nil},
		{"unknown exception", "SPDX-License-Identifier: GPL-2.0-only WITH Made-Up-1.0", nil},
		{"unsupported nesting", "SPDX-License-Identifier: MIT OR (BSD-3-Clause AND Apache-2.0)", nil},
		{"malformed", "SPDX-License-Identifier: MIT OR", nil},
		{"url", "See https://www.apache.org/licenses/LICENSE-2.0", nil},
		{"mention", "We considered MIT or Apache-2.0 in the design notes.", nil},
		{"empty", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := Grants([]byte(tc.data), 0); !reflect.DeepEqual(got, tc.expected) {
				t.Fatalf("got %+v, want %+v", got, tc.expected)
			}
		})
	}
}

func TestGrantsPreserveSingleAndAmbiguousTexts(t *testing.T) {
	for _, tc := range []struct{ id, body string }{{"0BSD", zeroBSD}, {"Apache-2.0", apache}} {
		data := []byte("For comparison see the MIT license.\n\n" + tc.body + "\n")
		id, confidence, ok := Classify(data, 0)
		if !ok || id != tc.id {
			t.Fatalf("legacy result %q %g %t", id, confidence, ok)
		}
		want := []Grant{{SPDXID: id, StartLine: 3, EndLine: strings.Count(string(data), "\n"), Confidence: confidence}}
		if got := Grants(data, 0); !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if got := Grants(data, confidence+1); len(got) != 0 {
			t.Fatalf("threshold ignored: %+v", got)
		}
	}
	data := []byte(zeroBSD + "\n\n" + apache)
	got := Grants(data, 0)
	if len(got) != 2 || got[0].SPDXID != "0BSD" || got[1].SPDXID != "Apache-2.0" || !got[0].Ambiguous || !got[1].Ambiguous || got[0].Expression != "" || got[1].Expression != "" {
		t.Fatalf("unrelated sections = %+v", got)
	}
}

func TestGrantsFileListAndRemainder(t *testing.T) {
	text := "The following files retain their original copyright and license:\n\n    alpha.go beta.go\n    gamma.go\n\n" + zeroBSD + "\n\nAll remaining files are covered by the Apache license:\n\n" + apache
	got := Grants([]byte(text), 0)
	if len(got) != 2 || got[0].Scope != "alpha.go beta.go gamma.go" || got[0].SPDXID != "0BSD" || got[0].StartLine != 1 || got[1].Scope != "All remaining files" || got[1].SPDXID != "Apache-2.0" || got[1].StartLine != 17 {
		t.Fatalf("grants = %+v", got)
	}
}

func TestGrantsRepeatedParagraph(t *testing.T) {
	notice, disclaimer, _ := strings.Cut(zeroBSD, "\n\n")
	for _, repeated := range []string{notice + "\n\n" + zeroBSD, zeroBSD + "\n\n" + disclaimer} {
		text := "Files: helper.c\n\n" + repeated + "\n\nFiles: main.c\n\n" + apache
		got := Grants([]byte(text), 0)
		if len(got) != 2 || got[0].Scope != "helper.c" || got[0].SPDXID != "0BSD" || got[1].Scope != "main.c" || got[1].SPDXID != "Apache-2.0" {
			t.Fatalf("repeated paragraph: %+v", got)
		}
	}
}

func TestGrantsDoNotLoseNamedSectionsInLongNotices(t *testing.T) {
	text := strings.Repeat("Unrelated acknowledgements.\n", 200) + "\nFiles: helper.c\n\n" + zeroBSD + "\n\nFiles: main.c\n\n" + apache
	got := Grants([]byte(text), 0)
	if len(got) != 2 || got[0].Scope != "helper.c" || got[0].SPDXID != "0BSD" || got[1].Scope != "main.c" || got[1].SPDXID != "Apache-2.0" {
		t.Fatalf("long notice: %+v", got)
	}
}

func TestGrantsChoiceWithBodiesAndIndependentSection(t *testing.T) {
	const expr = "0BSD OR Apache-2.0"
	data := []byte("Files: main.go\nSPDX-License-Identifier: " + expr + "\n\n" + zeroBSD + "\n\n" + apache + "\n\nFiles: extra.go\n\n" + zeroBSD)
	got := Grants(data, 0)
	if len(got) != 3 || got[0].Scope != "main.go" || got[0].Expression != expr || got[1].Scope != "main.go" || got[1].Expression != expr || got[2].Scope != "extra.go" || got[2].Expression != "" || got[2].SPDXID != "0BSD" {
		t.Fatalf("choice with texts = %+v", got)
	}
}
