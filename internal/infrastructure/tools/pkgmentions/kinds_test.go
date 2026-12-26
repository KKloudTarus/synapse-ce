package pkgmentions

import "testing"

func TestHasScript(t *testing.T) {
	const statement = "import pad from 'left-pad'\n"
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"prose":                      {"- bump left-pad\n", false},
		"import":                     {statement, true},
		"import and a tab":           {"import\tpad from 'left-pad'\n", true},
		"export":                     {"export\u00a0* from 'left-pad'\n", true},
		"longer word":                {"imported left-pad\n", false},
		"script":                     {"<SCRIPT>\n", true},
		"sample":                     {"```js\n" + statement + "```\n", false},
		"sample with tildes":         {"~~~ js `x`\n" + statement + "~~~\n", false},
		"sample in a sample":         {"````md\n```js\n" + statement + "```\n" + statement + "````\n", false},
		"after a sample":             {"```\nx\n```\n" + statement, true},
		"after a longer end":         {"```\nx\n`````  \n" + statement, true},
		"end with a text":            {"```\nx\n``` js\n" + statement + "```\n", false},
		"end with another character": {"```\n~~~\n" + statement + "```\n", false},
		"backtick in the line":       {"```foo`bar\n" + statement + "```\nx\n```\n", true},
		"code by indentation":        {"    ```\n" + statement + "    ```\n", true},
		"no end":                     {"```\nx\n", true},
		"Windows line ends":          {"```js\r\nimport pad from 'left-pad'\r\n```\r\n", false},
	} {
		if got := hasScript([]byte(tc.content)); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
