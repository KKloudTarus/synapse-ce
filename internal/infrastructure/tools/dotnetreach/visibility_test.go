package dotnetreach

import (
	"encoding/binary"
	"reflect"
	"sort"
	"strconv"
	"testing"
)

// TypeAttributes visibility values the fixtures use besides the ones metadata.go names.
const (
	visNotPublicTest        = 0
	visNestedPrivateTest    = 3
	visNestedAssemblyTest   = 5
	visNestedFamANDAssmTest = 6
)

// fxType is one TypeDef in a visibility fixture. parent names the enclosing type's label ("" for top-level);
// ns is the type's own namespace ("" for none, as compilers emit for nested types).
type fxType struct {
	label  string
	ns     string
	vis    uint32
	parent string
}

// visibilityMetadata builds metadata with Module, TypeDef and NestedClass tables. order lists the indexes of
// types in the TypeDef row order to emit, so a test can reorder declarations; nesting rows follow the order.
// nestedRows overrides the NestedClass rows (1-based TypeDef indexes) when non-nil, for malformed metadata.
func visibilityMetadata(t *testing.T, types []fxType, order []int, nestedRows [][2]uint16, extraStrings ...string) []byte {
	t.Helper()
	return visibilityMetadataWithRefs(t, types, order, nestedRows, nil, extraStrings...)
}

// fxTypeRef is one TypeRef row: a referenced type's name and namespace.
type fxTypeRef struct{ name, ns string }

// visibilityMetadataWithRefs is visibilityMetadata plus a TypeRef table holding typeRefs.
func visibilityMetadataWithRefs(t *testing.T, types []fxType, order []int, nestedRows [][2]uint16, typeRefs []fxTypeRef, extraStrings ...string) []byte {
	t.Helper()
	var items []string
	for _, ty := range types {
		items = append(items, ty.label)
		if ty.ns != "" {
			items = append(items, ty.ns)
		}
	}
	for _, ref := range typeRefs {
		items = append(items, ref.name, ref.ns)
	}
	items = append(items, extraStrings...)
	heap, off := stringsHeap(dedupStrings(items)...)

	rowOf := map[string]uint16{} // label -> 1-based TypeDef row in emitted order
	for pos, idx := range order {
		rowOf[types[idx].label] = uint16(pos + 1)
	}
	rowBytes := make([]byte, 2+2+3*2) // one Module row
	for _, ref := range typeRefs {
		row := make([]byte, 6) // ResolutionScope, TypeName, TypeNamespace
		binary.LittleEndian.PutUint16(row[2:], uint16(off[ref.name]))
		binary.LittleEndian.PutUint16(row[4:], uint16(off[ref.ns]))
		rowBytes = append(rowBytes, row...)
	}
	for _, idx := range order {
		ty := types[idx]
		row := make([]byte, 14)
		binary.LittleEndian.PutUint32(row[0:], ty.vis)
		binary.LittleEndian.PutUint16(row[4:], uint16(off[ty.label]))
		if ty.ns != "" {
			binary.LittleEndian.PutUint16(row[6:], uint16(off[ty.ns]))
		}
		rowBytes = append(rowBytes, row...)
	}
	if nestedRows == nil {
		for _, idx := range order {
			if p := types[idx].parent; p != "" {
				nestedRows = append(nestedRows, [2]uint16{rowOf[types[idx].label], rowOf[p]})
			}
		}
		sort.Slice(nestedRows, func(i, j int) bool { return nestedRows[i][0] < nestedRows[j][0] })
	}
	for _, nr := range nestedRows {
		row := make([]byte, 4)
		binary.LittleEndian.PutUint16(row[0:], nr[0])
		binary.LittleEndian.PutUint16(row[2:], nr[1])
		rowBytes = append(rowBytes, row...)
	}
	valid := uint64(1)<<tblModule | uint64(1)<<tblTypeDef
	counts := map[int]uint32{tblModule: 1, tblTypeDef: uint32(len(types))}
	if len(typeRefs) > 0 {
		valid |= uint64(1) << tblTypeRef
		counts[tblTypeRef] = uint32(len(typeRefs))
	}
	if len(nestedRows) > 0 {
		valid |= uint64(1) << tblNestedClass
		counts[tblNestedClass] = uint32(len(nestedRows))
	}
	return assembleMetadata(buildTablesStream(valid, counts, rowBytes), heap)
}

// dedupStrings drops repeated heap strings so a label shared by a type and a type reference keeps one
// offset.
func dedupStrings(items []string) []string {
	seen := map[string]bool{}
	out := items[:0:0]
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func identityOrder(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func reversedOrder(n int) []int {
	out := identityOrder(n)
	for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// TestNamespaceAttributionFollowsEffectiveVisibility checks that a namespace is attributed only when a type
// another assembly can reference declares it, that the reason for every decision is kept, and that the
// result does not depend on the order of the TypeDef rows.
func TestNamespaceAttributionFollowsEffectiveVisibility(t *testing.T) {
	type want struct {
		included map[string]NamespaceReason
		omitted  map[string]NamespaceReason
	}
	ivt := []fxTypeRef{{name: "InternalsVisibleToAttribute", ns: "System.Runtime.CompilerServices"}}
	cases := []struct {
		name  string
		types []fxType
		refs  []fxTypeRef
		extra []string
		want  want
	}{
		{
			// The four-label panel: two supported public namespaces, an internal helper copied into a
			// third-party namespace (the unrelated association), and the <Module> pseudo-type.
			name: "internal helper in an unrelated namespace is omitted",
			types: []fxType{
				{label: "<Module>", vis: visNotPublicTest},
				{label: "S3Client", ns: "Acme.Storage", vis: visPublic},
				{label: "PutRequest", ns: "Acme.Storage.Model", vis: visPublic},
				{label: "JsonHelper", ns: "Newtonsoft.Json.Utilities", vis: visNotPublicTest},
			},
			want: want{
				included: map[string]NamespaceReason{"acme.storage": ReasonVisibleType, "acme.storage.model": ReasonVisibleType},
				omitted:  map[string]NamespaceReason{"newtonsoft.json.utilities": ReasonNonPublicOnly},
			},
		},
		{
			name: "public nested type inside an internal enclosing type is omitted",
			types: []fxType{
				{label: "Hidden", ns: "Acme.Internal", vis: visNotPublicTest},
				{label: "Exposed", vis: visNestedPublic, parent: "Hidden"},
			},
			want: want{omitted: map[string]NamespaceReason{"acme.internal": ReasonNonPublicOnly}},
		},
		{
			// Inner carries its own namespace, so only the visibility of its whole chain decides it.
			name: "visible enclosing chain attributes the nested namespace",
			types: []fxType{
				{label: "Outer", ns: "Acme.Api", vis: visPublic},
				{label: "Middle", vis: visNestedPublic, parent: "Outer"},
				{label: "Inner", ns: "Acme.Inner", vis: visNestedFamily, parent: "Middle"},
			},
			want: want{included: map[string]NamespaceReason{"acme.api": ReasonVisibleType, "acme.inner": ReasonVisibleType}},
		},
		{
			name: "an internal link in the chain hides the nested namespace",
			types: []fxType{
				{label: "Outer", ns: "Acme.Api", vis: visPublic},
				{label: "Middle", vis: visNestedAssemblyTest, parent: "Outer"},
				{label: "Inner", ns: "Acme.Inner", vis: visNestedPublic, parent: "Middle"},
			},
			want: want{
				included: map[string]NamespaceReason{"acme.api": ReasonVisibleType},
				omitted:  map[string]NamespaceReason{"acme.inner": ReasonNonPublicOnly},
			},
		},
		{
			// protected and protected internal nested types are reachable from a derived type elsewhere;
			// private, internal and private protected ones are not.
			name: "nested accessibility levels",
			types: []fxType{
				{label: "Base", ns: "Acme.Base", vis: visPublic},
				{label: "Fam", ns: "Ns.Family", vis: visNestedFamily, parent: "Base"},
				{label: "FamOrAsm", ns: "Ns.FamOrAssem", vis: visNestedFamORAssem, parent: "Base"},
				{label: "Priv", ns: "Ns.Private", vis: visNestedPrivateTest, parent: "Base"},
				{label: "Asm", ns: "Ns.Assembly", vis: visNestedAssemblyTest, parent: "Base"},
				{label: "FamAndAsm", ns: "Ns.FamAndAssem", vis: visNestedFamANDAssmTest, parent: "Base"},
			},
			want: want{
				included: map[string]NamespaceReason{"acme.base": ReasonVisibleType, "ns.family": ReasonVisibleType, "ns.famorassem": ReasonVisibleType},
				omitted:  map[string]NamespaceReason{"ns.private": ReasonNonPublicOnly, "ns.assembly": ReasonNonPublicOnly, "ns.famandassem": ReasonNonPublicOnly},
			},
		},
		{
			name: "a namespace with both an internal and a public type is attributed",
			types: []fxType{
				{label: "Impl", ns: "Acme.Core", vis: visNotPublicTest},
				{label: "Api", ns: "Acme.Core", vis: visPublic},
			},
			want: want{included: map[string]NamespaceReason{"acme.core": ReasonVisibleType}},
		},
		{
			// A friend assembly can reference internal types, and the scanned project may be that friend.
			name: "InternalsVisibleTo keeps nonpublic namespaces attributed",
			types: []fxType{
				{label: "Api", ns: "Acme.Core", vis: visPublic},
				{label: "Impl", ns: "Acme.Core.Impl", vis: visNotPublicTest},
			},
			refs: ivt,
			want: want{included: map[string]NamespaceReason{"acme.core": ReasonVisibleType, "acme.core.impl": ReasonFriendAssembly}},
		},
		{
			// An internal type whose name only ends in the attribute's name is not a friend declaration.
			name: "a type name ending in InternalsVisibleToAttribute is not a friend declaration",
			types: []fxType{
				{label: "Api", ns: "Acme.Core", vis: visPublic},
				{label: "CustomInternalsVisibleToAttribute", ns: "Acme.Core.Impl", vis: visNotPublicTest},
			},
			want: want{
				included: map[string]NamespaceReason{"acme.core": ReasonVisibleType},
				omitted:  map[string]NamespaceReason{"acme.core.impl": ReasonNonPublicOnly},
			},
		},
		{
			// The bare name in the string heap, with no TypeRef or TypeDef naming it, is not a reference.
			name: "the attribute name alone in the string heap is not a friend declaration",
			types: []fxType{
				{label: "Api", ns: "Acme.Core", vis: visPublic},
				{label: "Impl", ns: "Acme.Core.Impl", vis: visNotPublicTest},
			},
			extra: []string{"InternalsVisibleToAttribute"},
			want: want{
				included: map[string]NamespaceReason{"acme.core": ReasonVisibleType},
				omitted:  map[string]NamespaceReason{"acme.core.impl": ReasonNonPublicOnly},
			},
		},
		{
			// The right name in another namespace is a different type.
			name: "InternalsVisibleToAttribute outside System.Runtime.CompilerServices is not a friend declaration",
			types: []fxType{
				{label: "Api", ns: "Acme.Core", vis: visPublic},
				{label: "Impl", ns: "Acme.Core.Impl", vis: visNotPublicTest},
			},
			refs: []fxTypeRef{{name: "InternalsVisibleToAttribute", ns: "Acme.Polyfills"}},
			want: want{
				included: map[string]NamespaceReason{"acme.core": ReasonVisibleType},
				omitted:  map[string]NamespaceReason{"acme.core.impl": ReasonNonPublicOnly},
			},
		},
	}
	for _, tc := range cases {
		for orderName, order := range map[string][]int{"declared": identityOrder(len(tc.types)), "reversed": reversedOrder(len(tc.types))} {
			t.Run(tc.name+"/"+orderName, func(t *testing.T) {
				attr, err := metadataAttribution(visibilityMetadataWithRefs(t, tc.types, order, nil, tc.refs, tc.extra...))
				if err != nil {
					t.Fatal(err)
				}
				if !attr.Complete {
					t.Fatalf("want a complete reading, got incomplete: %s", attr.Incomplete)
				}
				wantIncluded, wantOmitted := tc.want.included, tc.want.omitted
				if wantIncluded == nil {
					wantIncluded = map[string]NamespaceReason{}
				}
				if wantOmitted == nil {
					wantOmitted = map[string]NamespaceReason{}
				}
				if !reflect.DeepEqual(attr.Included, wantIncluded) {
					t.Errorf("included = %v, want %v", attr.Included, wantIncluded)
				}
				if !reflect.DeepEqual(attr.Omitted, wantOmitted) {
					t.Errorf("omitted = %v, want %v", attr.Omitted, wantOmitted)
				}
			})
		}
	}
}

// TestNamespaceAttributionFailsClosedOnMissingNesting checks that nesting metadata that is absent or
// inconsistent makes the reading incomplete instead of guessing a nested type's visibility.
func TestNamespaceAttributionFailsClosedOnMissingNesting(t *testing.T) {
	cases := []struct {
		name       string
		types      []fxType
		nestedRows [][2]uint16
	}{
		{
			name: "nested type without a NestedClass row",
			types: []fxType{
				{label: "Outer", ns: "Acme.Api", vis: visPublic},
				{label: "Orphan", ns: "Acme.Orphan", vis: visNestedPublic},
			},
		},
		{
			name: "NestedClass row naming a missing TypeDef",
			types: []fxType{
				{label: "Outer", ns: "Acme.Api", vis: visPublic},
				{label: "Inner", ns: "Acme.Inner", vis: visNestedPublic},
			},
			nestedRows: [][2]uint16{{2, 9}},
		},
		{
			name: "nesting cycle",
			types: []fxType{
				{label: "A", ns: "Acme.A", vis: visNestedPublic},
				{label: "B", ns: "Acme.B", vis: visNestedPublic},
			},
			nestedRows: [][2]uint16{{1, 2}, {2, 1}},
		},
		{
			name: "top-level visibility listed as nested",
			types: []fxType{
				{label: "Outer", ns: "Acme.Api", vis: visPublic},
				{label: "Other", ns: "Acme.Other", vis: visPublic},
			},
			nestedRows: [][2]uint16{{2, 1}},
		},
		{
			name: "type with two enclosing types",
			types: []fxType{
				{label: "Outer", ns: "Acme.Api", vis: visPublic},
				{label: "Second", ns: "Acme.Second", vis: visPublic},
				{label: "Inner", ns: "Acme.Inner", vis: visNestedPublic},
			},
			nestedRows: [][2]uint16{{3, 1}, {3, 2}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			md := visibilityMetadata(t, tc.types, identityOrder(len(tc.types)), tc.nestedRows)
			attr, err := metadataAttribution(md)
			if err != nil {
				t.Fatal(err)
			}
			if attr.Complete || attr.Incomplete == "" {
				t.Fatalf("want an incomplete reading with a reason, got complete=%v reason=%q included=%v",
					attr.Complete, attr.Incomplete, attr.Included)
			}
			if got, complete, err := metadataNamespaces(md); err != nil || complete || got != nil {
				t.Errorf("metadataNamespaces must fail closed: got=%v complete=%v err=%v", got, complete, err)
			}
		})
	}
}

// TestNamespaceAttributionFailsClosedOnVisibleNestedGlobalType checks that a visible nested type whose
// outermost type sits in the global namespace keeps the global-namespace fail-closed rule.
func TestNamespaceAttributionFailsClosedOnVisibleNestedGlobalType(t *testing.T) {
	types := []fxType{
		{label: "GlobalOuter", vis: visPublic},
		{label: "Inner", vis: visNestedPublic, parent: "GlobalOuter"},
		{label: "Api", ns: "Acme.Api", vis: visPublic},
	}
	for orderName, order := range map[string][]int{"declared": identityOrder(len(types)), "reversed": reversedOrder(len(types))} {
		t.Run(orderName, func(t *testing.T) {
			attr, err := metadataAttribution(visibilityMetadata(t, types, order, nil))
			if err != nil {
				t.Fatal(err)
			}
			if attr.Complete {
				t.Fatalf("a visible global-namespace type is referenceable without a namespace; got included=%v", attr.Included)
			}
		})
	}
}

// TestTableLayoutLocatesNestedClassAfterEveryTable checks the NestedClass offset with every earlier table
// present, so each row width contributes, and wide (4-byte) heap indexes.
func TestTableLayoutLocatesNestedClassAfterEveryTable(t *testing.T) {
	l := tableLayout{strIdx: 4, guidIdx: 4, blobIdx: 4}
	for id := 0; id < tblNestedClass; id++ {
		l.rows[id] = 1
	}
	got, ok := l.tableOffset(24, tblNestedClass)
	if !ok {
		t.Fatal("every table before NestedClass must have a known row width")
	}
	// Widths from ECMA-335 II.22 with 4-byte heap indexes and 2-byte table indexes (one row each).
	want := []int{
		2 + 4 + 3*4,           // Module
		2 + 2*4,               // TypeRef
		4 + 2*4 + 2 + 4,       // TypeDef: Flags, Name, Namespace, Extends, FieldList, MethodList
		2,                     // FieldPtr
		2 + 4 + 4,             // Field
		2,                     // MethodPtr
		4 + 2 + 2 + 4 + 4 + 2, // MethodDef
		2,                     // ParamPtr
		2 + 2 + 4,             // Param
		2 + 2,                 // InterfaceImpl
		2 + 4 + 4,             // MemberRef
		2 + 2 + 4,             // Constant
		2 + 2 + 4,             // CustomAttribute
		2 + 4,                 // FieldMarshal
		2 + 2 + 4,             // DeclSecurity
		2 + 4 + 2,             // ClassLayout
		4 + 2,                 // FieldLayout
		4,                     // StandAloneSig
		2 + 2,                 // EventMap
		2,                     // EventPtr
		2 + 4 + 2,             // Event
		2 + 2,                 // PropertyMap
		2,                     // PropertyPtr
		2 + 4 + 4,             // Property
		2 + 2 + 2,             // MethodSemantics
		2 + 2 + 2,             // MethodImpl
		4,                     // ModuleRef
		4,                     // TypeSpec
		2 + 2 + 4 + 2,         // ImplMap
		4 + 2,                 // FieldRVA
		4 + 4,                 // EncLog
		4,                     // EncMap
		4 + 8 + 4 + 4 + 2*4,   // Assembly
		4,                     // AssemblyProcessor
		12,                    // AssemblyOS
		8 + 4 + 4 + 2*4 + 4,   // AssemblyRef
		4 + 2,                 // AssemblyRefProcessor
		12 + 2,                // AssemblyRefOS
		4 + 4 + 4,             // File
		4 + 4 + 2*4 + 2,       // ExportedType
		4 + 4 + 4 + 2,         // ManifestResource
	}
	sum := int64(24)
	for _, w := range want {
		sum += int64(w)
	}
	if got != sum {
		t.Fatalf("NestedClass offset = %d, want %d", got, sum)
	}
}

// TestNamespaceAttributionResolvesDeepNestingChain checks a long enclosing chain resolves every row to
// its top-level type: the innermost type's namespace comes from the outermost type, and visibility
// follows the whole chain.
func TestNamespaceAttributionResolvesDeepNestingChain(t *testing.T) {
	const depth = 4000
	types := []fxType{{label: "Root", ns: "Acme.Deep", vis: visPublic}}
	for i := 1; i < depth; i++ {
		types = append(types, fxType{label: "N" + strconv.Itoa(i), vis: visNestedPublic, parent: types[i-1].label})
	}
	types = append(types, fxType{label: "Leaf", ns: "Acme.Leaf", vis: visNestedAssemblyTest, parent: types[depth-1].label})
	for orderName, order := range map[string][]int{"declared": identityOrder(len(types)), "reversed": reversedOrder(len(types))} {
		t.Run(orderName, func(t *testing.T) {
			attr, err := metadataAttribution(visibilityMetadata(t, types, order, nil))
			if err != nil {
				t.Fatal(err)
			}
			if !attr.Complete {
				t.Fatalf("want a complete reading, got incomplete: %s", attr.Incomplete)
			}
			wantIncluded := map[string]NamespaceReason{"acme.deep": ReasonVisibleType}
			wantOmitted := map[string]NamespaceReason{"acme.leaf": ReasonNonPublicOnly}
			if !reflect.DeepEqual(attr.Included, wantIncluded) || !reflect.DeepEqual(attr.Omitted, wantOmitted) {
				t.Fatalf("included = %v omitted = %v; want %v and %v", attr.Included, attr.Omitted, wantIncluded, wantOmitted)
			}
		})
	}
}

func TestRootTypesReportsCycle(t *testing.T) {
	types := []typeDef{{visibility: visNestedPublic, enclosing: 2}, {visibility: visNestedPublic, enclosing: 1}}
	if _, ok := rootTypes(types); ok {
		t.Fatal("rootTypes accepted an enclosing cycle")
	}
	chain := []typeDef{{visibility: visPublic}, {visibility: visNestedPublic, enclosing: 1}, {visibility: visNestedPublic, enclosing: 2}}
	roots, ok := rootTypes(chain)
	if !ok || !reflect.DeepEqual(roots, []int{0, 0, 0}) {
		t.Fatalf("rootTypes(chain) = %v, %v; want [0 0 0], true", roots, ok)
	}
}
