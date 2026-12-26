package sourcepolicy

import (
	"path"
	"strings"
)

// The list is fixed on purpose. A repository can make the inventory measure any file as code, for example with an
// editor modeline, so one measured file must not speak for another with the same extension.
var codeExtensions = extensions(".go .py .pyi .js .jsx .mjs .cjs .ts .tsx .mts .cts .vue .svelte .java .kt .kts " +
	".scala .groovy .clj .c .h .cc .cpp .cxx .hh .hpp .hxx .m .mm .cs .vb .fs .rs .swift .rb .php .pl .pm .lua .r " +
	".dart .ex .exs .erl .hs .ml .sol .zig .jl .css .scss .sass .less .html .htm")

func extensions(list string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, extension := range strings.Fields(list) {
		out[extension] = struct{}{}
	}
	return out
}

// CodePath reports whether the name alone says that a file is source code. It decides for a file that the
// inventory did not see, such as a deleted one. It leaves out formats that often configure, such as shell scripts,
// Dockerfiles and Terraform.
func CodePath(p string) bool {
	_, ok := codeExtensions[strings.ToLower(path.Ext(p))]
	return ok
}
