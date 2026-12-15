package dotnetreach

import (
	"bytes"
	"debug/pe"
	"fmt"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// maxAssemblyBytes bounds an assembly we will read into memory (a hostile or corrupt .dll).
const maxAssemblyBytes = 96 << 20

// maxMetadataRows caps how many rows of any metadata table we iterate, so a corrupt count field cannot make
// the reader loop for a very long time.
const maxMetadataRows = 8 << 20

// ExportedNamespaces returns the namespaces of a .NET assembly's public surface, read from its ECMA-335
// metadata: a namespace counts only when a type another assembly can reference declares it (see
// ReadNamespaceAttribution). complete is false when the reading is partial (type forwarders this reader does
// not follow, unsupported or inconsistent metadata, a visible global-namespace type), so the caller must fail
// closed: a package whose namespaces are only partially known must never be concluded unreachable. It reads
// bytes only and never executes the assembly.
func ExportedNamespaces(assembly []byte) (namespaces []string, complete bool, err error) {
	attr, err := ReadNamespaceAttribution(assembly)
	if err != nil {
		return nil, false, err
	}
	if !attr.Complete {
		return nil, false, nil
	}
	return attr.Namespaces(), true, nil
}

// ReadNamespaceAttribution reads an assembly's metadata and returns every declared namespace with the reason
// it is attributed to the public surface or omitted. Effective visibility follows the nesting chain: a public
// nested type inside an internal type is not reachable from another assembly.
func ReadNamespaceAttribution(assembly []byte) (NamespaceAttribution, error) {
	if len(assembly) == 0 {
		return NamespaceAttribution{}, fmt.Errorf("%w: empty assembly", shared.ErrValidation)
	}
	if len(assembly) > maxAssemblyBytes {
		return NamespaceAttribution{}, fmt.Errorf("%w: assembly exceeds %d bytes", shared.ErrValidation, maxAssemblyBytes)
	}
	metadata, err := locateMetadata(assembly)
	if err != nil {
		return NamespaceAttribution{}, err
	}
	return metadataAttribution(metadata)
}

// locateMetadata walks the PE structure to the ECMA-335 metadata root: the CLR runtime header (data
// directory entry 14) gives the CLI header, whose MetaData RVA/size point at the metadata root. It returns
// the metadata bytes (from the root to the end of its section) so downstream offsets, which are relative to
// the root, index cleanly.
func locateMetadata(assembly []byte) ([]byte, error) {
	f, err := pe.NewFile(bytes.NewReader(assembly))
	if err != nil {
		return nil, fmt.Errorf("%w: not a PE image: %v", shared.ErrValidation, err)
	}
	defer func() { _ = f.Close() }()

	var clrRVA, clrSize uint32
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) <= 14 {
			return nil, fmt.Errorf("%w: PE has no CLR data directory", shared.ErrValidation)
		}
		clrRVA, clrSize = oh.DataDirectory[14].VirtualAddress, oh.DataDirectory[14].Size
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) <= 14 {
			return nil, fmt.Errorf("%w: PE has no CLR data directory", shared.ErrValidation)
		}
		clrRVA, clrSize = oh.DataDirectory[14].VirtualAddress, oh.DataDirectory[14].Size
	default:
		return nil, fmt.Errorf("%w: unknown PE optional header", shared.ErrValidation)
	}
	if clrRVA == 0 || clrSize < 72 {
		return nil, fmt.Errorf("%w: not a managed assembly (no CLI header)", shared.ErrValidation)
	}

	cliHeader, err := readRVA(assembly, f.Sections, clrRVA, 16)
	if err != nil {
		return nil, err
	}
	// CLI header (II.25.3.3): MetaData directory (RVA, size) is at offset 8.
	metaRVA, ok := le32(cliHeader, 8)
	if !ok {
		return nil, fmt.Errorf("%w: truncated CLI header", shared.ErrValidation)
	}
	metaSize, _ := le32(cliHeader, 12)
	if metaRVA == 0 {
		return nil, fmt.Errorf("%w: managed assembly has no metadata", shared.ErrValidation)
	}
	// Read from the metadata root to the end of its containing section so root-relative offsets resolve.
	metadata, err := readRVAToSectionEnd(assembly, f.Sections, metaRVA)
	if err != nil {
		return nil, err
	}
	if metaSize > 0 && uint32(len(metadata)) > metaSize {
		metadata = metadata[:metaSize]
	}
	return metadata, nil
}

// NamespaceReason records why a namespace is, or is not, attributed to an assembly's public surface.
type NamespaceReason string

const (
	// ReasonVisibleType: a type reachable from another assembly declares the namespace (a public top-level
	// type, or a public or protected nested type whose whole enclosing chain is reachable).
	ReasonVisibleType NamespaceReason = "visible_type"
	// ReasonFriendAssembly: only nonpublic types declare the namespace, but the assembly references or
	// defines System.Runtime.CompilerServices.InternalsVisibleToAttribute, so a friend assembly may
	// reference them. The namespace stays attributed.
	ReasonFriendAssembly NamespaceReason = "friend_assembly_nonpublic_type"
	// ReasonNonPublicOnly: only types no other assembly can reference declare the namespace, so it is omitted.
	ReasonNonPublicOnly NamespaceReason = "nonpublic_types_only"
)

// NamespaceAttribution is the namespace evidence one assembly's metadata supports. Included holds the
// namespaces a consumer can reference, Omitted the ones declared only by types invisible outside the
// assembly, each with its reason. When Complete is false the reading is partial (Incomplete says why) and the
// caller must fail closed: a package whose namespaces are only partially known is never concluded unreachable.
type NamespaceAttribution struct {
	Included   map[string]NamespaceReason
	Omitted    map[string]NamespaceReason
	Complete   bool
	Incomplete string
}

// Namespaces returns the included namespaces, sorted.
func (a NamespaceAttribution) Namespaces() []string {
	out := make([]string, 0, len(a.Included))
	for ns := range a.Included {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}

func incompleteAttribution(reason string) NamespaceAttribution {
	return NamespaceAttribution{Incomplete: reason}
}

// metadataNamespaces parses the metadata root and returns the namespaces of the assembly's public surface.
// complete is false when the reading is partial (see metadataAttribution).
func metadataNamespaces(md []byte) ([]string, bool, error) {
	attr, err := metadataAttribution(md)
	if err != nil {
		return nil, false, err
	}
	if !attr.Complete {
		return nil, false, nil
	}
	return attr.Namespaces(), true, nil
}

// metadataAttribution parses the metadata root (II.24.2.1), finds the #~ tables stream and #Strings heap, and
// attributes the namespaces of every TypeDef. The reading is incomplete when the ExportedType table has rows
// (type forwarders this reader does not resolve) or the metadata uses the #- layout.
func metadataAttribution(md []byte) (NamespaceAttribution, error) {
	if sig, ok := le32(md, 0); !ok || sig != 0x424A5342 { // "BSJB"
		return NamespaceAttribution{}, fmt.Errorf("%w: bad metadata signature", shared.ErrValidation)
	}
	verLen, ok := le32(md, 12)
	if !ok || verLen > uint32(len(md)) {
		return NamespaceAttribution{}, fmt.Errorf("%w: bad metadata version length", shared.ErrValidation)
	}
	// After the version string (padded to 4): Flags (u16), Streams (u16), then stream headers.
	pos := 16 + int(align4(verLen))
	streamsCount, ok := le16(md, pos+2)
	if !ok {
		return NamespaceAttribution{}, fmt.Errorf("%w: truncated metadata header", shared.ErrValidation)
	}
	pos += 4

	var tablesOff, tablesSize, stringsOff, stringsSize uint32
	haveTables, haveStrings, haveEditTables := false, false, false
	for i := 0; i < int(streamsCount); i++ {
		off, ok1 := le32(md, pos)
		size, ok2 := le32(md, pos+4)
		if !ok1 || !ok2 {
			return NamespaceAttribution{}, fmt.Errorf("%w: truncated stream header", shared.ErrValidation)
		}
		name, next, ok := streamName(md, pos+8)
		if !ok {
			return NamespaceAttribution{}, fmt.Errorf("%w: truncated stream name", shared.ErrValidation)
		}
		switch name {
		case "#~":
			tablesOff, tablesSize, haveTables = off, size, true
		case "#-":
			// Uncompressed / edit-and-continue metadata uses pointer tables (FieldPtr, MethodPtr, ...) that
			// change how TypeDef's list columns are sized. This reader only understands the optimized #~
			// layout, so it must fail closed rather than mis-size rows and read the wrong namespaces.
			haveEditTables = true
		case "#Strings":
			stringsOff, stringsSize, haveStrings = off, size, true
		}
		pos = next
	}
	if haveEditTables {
		// #- (uncompressed / edit) metadata is unsupported. Fail closed whenever it is present at all, even
		// beside a #~ stream: no genuine assembly carries both, so a mix is hostile and must never be parsed
		// as if the #~ were authoritative.
		return incompleteAttribution("uncompressed (#-) metadata is unsupported"), nil
	}
	if !haveTables || !haveStrings {
		return NamespaceAttribution{}, fmt.Errorf("%w: assembly missing #~ or #Strings stream", shared.ErrValidation)
	}
	tables := boundedSlice(md, tablesOff, tablesSize)
	strHeap := boundedSlice(md, stringsOff, stringsSize)
	if tables == nil || strHeap == nil {
		return NamespaceAttribution{}, fmt.Errorf("%w: stream bounds out of range", shared.ErrValidation)
	}
	return typeDefAttribution(tables, strHeap)
}

// ECMA-335 metadata table ids (II.22), in id order up to NestedClass, plus the later tables a coded index
// can name.
const (
	tblModule = iota
	tblTypeRef
	tblTypeDef
	tblFieldPtr
	tblField
	tblMethodPtr
	tblMethodDef
	tblParamPtr
	tblParam
	tblInterfaceImpl
	tblMemberRef
	tblConstant
	tblCustomAttribute
	tblFieldMarshal
	tblDeclSecurity
	tblClassLayout
	tblFieldLayout
	tblStandAloneSig
	tblEventMap
	tblEventPtr
	tblEvent
	tblPropertyMap
	tblPropertyPtr
	tblProperty
	tblMethodSemantics
	tblMethodImpl
	tblModuleRef
	tblTypeSpec
	tblImplMap
	tblFieldRVA
	tblEncLog
	tblEncMap
	tblAssembly
	tblAssemblyProcessor
	tblAssemblyOS
	tblAssemblyRef
	tblAssemblyRefProcessor
	tblAssemblyRefOS
	tblFile
	tblExportedType
	tblManifestResource
	tblNestedClass
	tblGenericParam
	tblMethodSpec
	tblGenericParamConstraint
)

// TypeAttributes visibility values (II.23.1.15, mask 0x7). Values from NestedPublic up mark a nested type.
const (
	typeVisibilityMask  = 0x7
	visPublic           = 1
	visNestedPublic     = 2
	visNestedFamily     = 4
	visNestedFamORAssem = 7
)

// tableLayout holds the #~ row counts and heap index widths that size every metadata row (II.24.2.6).
type tableLayout struct {
	rows                     [64]uint32
	strIdx, guidIdx, blobIdx int
}

func (l tableLayout) simple(table int) int {
	if l.rows[table] >= 1<<16 {
		return 4
	}
	return 2
}

// coded returns the width of a coded index over tables with tagBits of tag: 2 bytes unless the largest
// referenced table needs more than 16-tagBits bits.
func (l tableLayout) coded(tagBits int, tables ...int) int {
	var largest uint32
	for _, t := range tables {
		if l.rows[t] > largest {
			largest = l.rows[t]
		}
	}
	if uint64(largest) >= uint64(1)<<uint(16-tagBits) {
		return 4
	}
	return 2
}

// rowSize returns the width of one row of table id (II.22) for every table up to NestedClass, and -1 for a
// table this reader does not size.
func (l tableLayout) rowSize(id int) int {
	s, g, b := l.strIdx, l.guidIdx, l.blobIdx
	typeDefOrRef := l.coded(2, tblTypeDef, tblTypeRef, tblTypeSpec)
	implementation := l.coded(2, tblFile, tblAssemblyRef, tblExportedType)
	methodDefOrRef := l.coded(1, tblMethodDef, tblMemberRef)
	switch id {
	case tblModule:
		return 2 + s + 3*g
	case tblTypeRef:
		return l.coded(2, tblModule, tblModuleRef, tblAssemblyRef, tblTypeRef) + 2*s
	case tblTypeDef:
		return 4 + 2*s + typeDefOrRef + l.simple(tblField) + l.simple(tblMethodDef)
	case tblFieldPtr:
		return l.simple(tblField)
	case tblField:
		return 2 + s + b
	case tblMethodPtr:
		return l.simple(tblMethodDef)
	case tblMethodDef:
		return 4 + 2 + 2 + s + b + l.simple(tblParam)
	case tblParamPtr:
		return l.simple(tblParam)
	case tblParam:
		return 2 + 2 + s
	case tblInterfaceImpl:
		return l.simple(tblTypeDef) + typeDefOrRef
	case tblMemberRef:
		return l.coded(3, tblTypeDef, tblTypeRef, tblModuleRef, tblMethodDef, tblTypeSpec) + s + b
	case tblConstant:
		return 2 + l.coded(2, tblField, tblParam, tblProperty) + b
	case tblCustomAttribute:
		hasCustomAttribute := l.coded(5, tblMethodDef, tblField, tblTypeRef, tblTypeDef, tblParam, tblInterfaceImpl,
			tblMemberRef, tblModule, tblDeclSecurity, tblProperty, tblEvent, tblStandAloneSig, tblModuleRef,
			tblTypeSpec, tblAssembly, tblAssemblyRef, tblFile, tblExportedType, tblManifestResource,
			tblGenericParam, tblGenericParamConstraint, tblMethodSpec)
		return hasCustomAttribute + l.coded(3, tblMethodDef, tblMemberRef) + b
	case tblFieldMarshal:
		return l.coded(1, tblField, tblParam) + b
	case tblDeclSecurity:
		return 2 + l.coded(2, tblTypeDef, tblMethodDef, tblAssembly) + b
	case tblClassLayout:
		return 2 + 4 + l.simple(tblTypeDef)
	case tblFieldLayout:
		return 4 + l.simple(tblField)
	case tblStandAloneSig:
		return b
	case tblEventMap:
		return l.simple(tblTypeDef) + l.simple(tblEvent)
	case tblEventPtr:
		return l.simple(tblEvent)
	case tblEvent:
		return 2 + s + typeDefOrRef
	case tblPropertyMap:
		return l.simple(tblTypeDef) + l.simple(tblProperty)
	case tblPropertyPtr:
		return l.simple(tblProperty)
	case tblProperty:
		return 2 + s + b
	case tblMethodSemantics:
		return 2 + l.simple(tblMethodDef) + l.coded(1, tblEvent, tblProperty)
	case tblMethodImpl:
		return l.simple(tblTypeDef) + 2*methodDefOrRef
	case tblModuleRef:
		return s
	case tblTypeSpec:
		return b
	case tblImplMap:
		return 2 + l.coded(1, tblField, tblMethodDef) + s + l.simple(tblModuleRef)
	case tblFieldRVA:
		return 4 + l.simple(tblField)
	case tblEncLog:
		return 4 + 4
	case tblEncMap:
		return 4
	case tblAssembly:
		return 4 + 4*2 + 4 + b + 2*s
	case tblAssemblyProcessor:
		return 4
	case tblAssemblyOS:
		return 3 * 4
	case tblAssemblyRef:
		return 4*2 + 4 + b + 2*s + b
	case tblAssemblyRefProcessor:
		return 4 + l.simple(tblAssemblyRef)
	case tblAssemblyRefOS:
		return 3*4 + l.simple(tblAssemblyRef)
	case tblFile:
		return 4 + s + b
	case tblExportedType:
		return 4 + 4 + 2*s + implementation
	case tblManifestResource:
		return 4 + 4 + s + implementation
	case tblNestedClass:
		return 2 * l.simple(tblTypeDef)
	}
	return -1
}

// tableOffset returns where table id starts in the #~ stream: row data begins at dataStart and the present
// tables follow in ascending id order.
func (l tableLayout) tableOffset(dataStart, id int) (int64, bool) {
	off := int64(dataStart)
	for t := 0; t < id; t++ {
		if l.rows[t] == 0 {
			continue
		}
		size := l.rowSize(t)
		if size < 0 {
			return 0, false
		}
		off += int64(l.rows[t]) * int64(size)
	}
	return off, true
}

// typeDef is one TypeDef row reduced to what namespace attribution needs.
type typeDef struct {
	visibility uint32
	name       uint32 // #Strings index of the type name
	namespace  uint32 // #Strings index; 0 is the global namespace
	enclosing  uint32 // 1-based TypeDef row of the enclosing type, 0 when top-level
}

// typeDefAttribution parses the #~ tables-stream header (II.24.2.6), reads every TypeDef row and the
// NestedClass table, and attributes each declared namespace to the public surface or omits it with a reason.
func typeDefAttribution(tables, strHeap []byte) (NamespaceAttribution, error) {
	// #~ header: Reserved(u32), Major(u8), Minor(u8), HeapSizes(u8), Reserved(u8), Valid(u64), Sorted(u64).
	heapSizes, ok := readByte(tables, 6)
	if !ok {
		return NamespaceAttribution{}, fmt.Errorf("%w: truncated tables header", shared.ErrValidation)
	}
	valid, ok := le64(tables, 8)
	if !ok {
		return NamespaceAttribution{}, fmt.Errorf("%w: truncated tables header", shared.ErrValidation)
	}
	layout := tableLayout{strIdx: 2, guidIdx: 2, blobIdx: 2}
	if heapSizes&0x01 != 0 {
		layout.strIdx = 4
	}
	if heapSizes&0x02 != 0 {
		layout.guidIdx = 4
	}
	if heapSizes&0x04 != 0 {
		layout.blobIdx = 4
	}

	// Row counts: one u32 per present table (bit set in Valid), in ascending table-id order.
	pos := 24
	for id := 0; id < 64; id++ {
		if valid&(uint64(1)<<uint(id)) == 0 {
			continue
		}
		count, ok := le32(tables, pos)
		if !ok {
			return NamespaceAttribution{}, fmt.Errorf("%w: truncated row-count array", shared.ErrValidation)
		}
		if count > maxMetadataRows {
			return NamespaceAttribution{}, fmt.Errorf("%w: implausible table row count", shared.ErrValidation)
		}
		layout.rows[id] = count
		pos += 4
	}

	// A type forwarder (ExportedType row) means a namespace this assembly appears to provide is actually
	// defined elsewhere; we do not resolve those, so their presence makes the reading incomplete.
	if layout.rows[tblExportedType] > 0 {
		return incompleteAttribution("type forwarders (ExportedType rows) are not followed"), nil
	}

	start, _ := layout.tableOffset(pos, tblTypeDef) // Module and TypeRef are always sized
	if start > int64(len(tables)) {
		return NamespaceAttribution{}, fmt.Errorf("%w: TypeDef table offset out of range", shared.ErrValidation)
	}
	typeDefRow := layout.rowSize(tblTypeDef)
	nsOffsetInRow := 4 + layout.strIdx // Flags then Name precede Namespace

	types := make([]typeDef, layout.rows[tblTypeDef])
	for r := range types {
		rowStart := start + int64(r)*int64(typeDefRow)
		if rowStart+int64(nsOffsetInRow+layout.strIdx) > int64(len(tables)) {
			return NamespaceAttribution{}, fmt.Errorf("%w: TypeDef row out of range", shared.ErrValidation)
		}
		flags, _ := le32(tables, int(rowStart)) // TypeAttributes: bits 0-2 are the visibility mask
		nameIdx, _ := heapIndex(tables, int(rowStart)+4, layout.strIdx)
		idx, _ := heapIndex(tables, int(rowStart)+nsOffsetInRow, layout.strIdx)
		types[r] = typeDef{visibility: flags & typeVisibilityMask, name: nameIdx, namespace: idx}
	}

	reason, err := readNestedClasses(tables, pos, layout, types)
	if err != nil {
		return NamespaceAttribution{}, err
	}
	if reason != "" {
		return incompleteAttribution(reason), nil
	}

	// InternalsVisibleToAttribute lets named friend assemblies reference nonpublic types. When the
	// assembly references or defines that exact type, nonpublic namespaces stay attributed, because the
	// scanned project may be one of those friends. A type whose name merely ends in the same text is not
	// the attribute.
	friends, err := referencesInternalsVisibleTo(tables, strHeap, pos, layout, types)
	if err != nil {
		return NamespaceAttribution{}, err
	}

	roots, ok := rootTypes(types)
	if !ok {
		return incompleteAttribution("TypeDef nesting forms a cycle"), nil
	}
	visible := make([]int8, len(types)) // 0 unknown, 1 visible, -1 not visible
	attr := NamespaceAttribution{Included: map[string]NamespaceReason{}, Omitted: map[string]NamespaceReason{}, Complete: true}
	for r := range types {
		root := roots[r]
		isVisible := effectivelyVisible(types, r, visible)
		nsIdx := types[r].namespace
		if nsIdx == 0 {
			nsIdx = types[root].namespace // a nested type lives in its outermost type's namespace
		}
		if nsIdx == 0 {
			// A type in the GLOBAL namespace. If it is visible it can be referenced with no namespace at all,
			// so namespace matching cannot prove the package unreferenced: fail closed. Nonpublic global
			// types (the `<Module>` pseudo-type, `<PrivateImplementationDetails>`, compiler helpers) are not
			// part of the consumable API and are ignored.
			if isVisible {
				return incompleteAttribution("a visible type is declared in the global namespace"), nil
			}
			continue
		}
		ns, ok := heapString(strHeap, nsIdx)
		if !ok {
			// A nonzero namespace index that does not resolve means we would silently drop a namespace this
			// type provides; fail closed rather than return a partial set.
			return NamespaceAttribution{}, fmt.Errorf("%w: TypeDef namespace string out of range", shared.ErrValidation)
		}
		if ns == "" {
			continue
		}
		ns = strings.ToLower(ns)
		switch {
		case isVisible:
			attr.Included[ns] = ReasonVisibleType
			delete(attr.Omitted, ns)
		case attr.Included[ns] != "":
			// Already attributed by a visible type (or as a friend namespace); keep the stronger reason.
		case friends:
			attr.Included[ns] = ReasonFriendAssembly
		default:
			attr.Omitted[ns] = ReasonNonPublicOnly
		}
	}
	return attr, nil
}

// readNestedClasses records each nested type's enclosing row from the NestedClass table. It returns a
// non-empty reason when nesting metadata is missing or inconsistent, so the caller reports the reading as
// incomplete instead of guessing a nested type's visibility.
func readNestedClasses(tables []byte, dataStart int, layout tableLayout, types []typeDef) (string, error) {
	if count := layout.rows[tblNestedClass]; count > 0 {
		start, ok := layout.tableOffset(dataStart, tblNestedClass)
		if !ok {
			return "a metadata table before NestedClass has an unknown layout", nil
		}
		idx := layout.simple(tblTypeDef)
		for r := uint32(0); r < count; r++ {
			rowStart := start + int64(r)*int64(2*idx)
			if rowStart+int64(2*idx) > int64(len(tables)) {
				return "", fmt.Errorf("%w: NestedClass row out of range", shared.ErrValidation)
			}
			nested, _ := heapIndex(tables, int(rowStart), idx)
			enclosing, _ := heapIndex(tables, int(rowStart)+idx, idx)
			if nested == 0 || enclosing == 0 || int(nested) > len(types) || int(enclosing) > len(types) {
				return "a NestedClass row names a TypeDef that does not exist", nil
			}
			t := &types[nested-1]
			if t.enclosing != 0 {
				return "a type has more than one enclosing type", nil
			}
			if t.visibility < visNestedPublic {
				return "a type with top-level visibility is listed as nested", nil
			}
			t.enclosing = enclosing
		}
	}
	for _, t := range types {
		if t.visibility >= visNestedPublic && t.enclosing == 0 {
			return "a nested type has no enclosing type", nil
		}
	}
	return "", nil
}

// rootTypes resolves every row's top-level type in one pass. Each row is walked once: a walk stops at
// the first row whose root is already known, and every row on the walked chain takes that root, so n
// nested rows cost O(n) in total. It reports false when the enclosing chain forms a cycle.
func rootTypes(types []typeDef) ([]int, bool) {
	roots := make([]int, len(types))
	for i := range roots {
		roots[i] = -1
	}
	onPath := make([]bool, len(types))
	var path []int
	for r := range types {
		if roots[r] >= 0 {
			continue
		}
		path = path[:0]
		root := -1
		for cur := r; ; {
			if roots[cur] >= 0 {
				root = roots[cur]
				break
			}
			if onPath[cur] {
				return nil, false
			}
			onPath[cur] = true
			path = append(path, cur)
			if types[cur].enclosing == 0 {
				root = cur
				break
			}
			cur = int(types[cur].enclosing) - 1
		}
		for _, p := range path {
			roots[p] = root
			onPath[p] = false
		}
	}
	return roots, true
}

const (
	internalsVisibleToName      = "InternalsVisibleToAttribute"
	internalsVisibleToNamespace = "System.Runtime.CompilerServices"
)

// referencesInternalsVisibleTo reports whether a TypeRef row names, or a TypeDef row defines,
// System.Runtime.CompilerServices.InternalsVisibleToAttribute by exact name and namespace. The C#
// compiler binds the attribute by its full name, so either form can carry a friend declaration.
func referencesInternalsVisibleTo(tables, strHeap []byte, dataStart int, layout tableLayout, types []typeDef) (bool, error) {
	isAttribute := func(nameIdx, nsIdx uint32) (bool, error) {
		name, ok := heapString(strHeap, nameIdx)
		if !ok {
			return false, fmt.Errorf("%w: type name string out of range", shared.ErrValidation)
		}
		if name != internalsVisibleToName {
			return false, nil
		}
		ns, ok := heapString(strHeap, nsIdx)
		if !ok {
			return false, fmt.Errorf("%w: type namespace string out of range", shared.ErrValidation)
		}
		return ns == internalsVisibleToNamespace, nil
	}
	if count := layout.rows[tblTypeRef]; count > 0 {
		start, _ := layout.tableOffset(dataStart, tblTypeRef) // only Module precedes TypeRef
		rowSize := layout.rowSize(tblTypeRef)
		nameOff := layout.coded(2, tblModule, tblModuleRef, tblAssemblyRef, tblTypeRef)
		for r := uint32(0); r < count; r++ {
			rowStart := start + int64(r)*int64(rowSize)
			if rowStart+int64(rowSize) > int64(len(tables)) {
				return false, fmt.Errorf("%w: TypeRef row out of range", shared.ErrValidation)
			}
			nameIdx, _ := heapIndex(tables, int(rowStart)+nameOff, layout.strIdx)
			nsIdx, _ := heapIndex(tables, int(rowStart)+nameOff+layout.strIdx, layout.strIdx)
			match, err := isAttribute(nameIdx, nsIdx)
			if err != nil || match {
				return match, err
			}
		}
	}
	for _, t := range types {
		match, err := isAttribute(t.name, t.namespace)
		if err != nil || match {
			return match, err
		}
	}
	return false, nil
}

// effectivelyVisible reports whether another assembly can reference row r: a public top-level type, or a
// public, protected or protected-internal nested type (a derived type in another assembly reaches protected
// members) whose enclosing chain is itself visible. Callers rule out cycles first with rootType.
func effectivelyVisible(types []typeDef, r int, memo []int8) bool {
	if memo[r] != 0 {
		return memo[r] > 0
	}
	t := types[r]
	result := false
	switch t.visibility {
	case visPublic:
		result = t.enclosing == 0
	case visNestedPublic, visNestedFamily, visNestedFamORAssem:
		result = t.enclosing != 0 && effectivelyVisible(types, int(t.enclosing)-1, memo)
	}
	memo[r] = -1
	if result {
		memo[r] = 1
	}
	return result
}

// --- bounded byte-reading helpers ---

func le16(b []byte, off int) (uint16, bool) {
	if off < 0 || off+2 > len(b) {
		return 0, false
	}
	return uint16(b[off]) | uint16(b[off+1])<<8, true
}

func le32(b []byte, off int) (uint32, bool) {
	if off < 0 || off+4 > len(b) {
		return 0, false
	}
	return uint32(b[off]) | uint32(b[off+1])<<8 | uint32(b[off+2])<<16 | uint32(b[off+3])<<24, true
}

func le64(b []byte, off int) (uint64, bool) {
	lo, ok1 := le32(b, off)
	hi, ok2 := le32(b, off+4)
	if !ok1 || !ok2 {
		return 0, false
	}
	return uint64(lo) | uint64(hi)<<32, true
}

func readByte(b []byte, off int) (byte, bool) {
	if off < 0 || off >= len(b) {
		return 0, false
	}
	return b[off], true
}

// heapIndex reads a 2- or 4-byte heap index.
func heapIndex(b []byte, off, size int) (uint32, bool) {
	if size == 4 {
		return le32(b, off)
	}
	v, ok := le16(b, off)
	return uint32(v), ok
}

// heapString reads a null-terminated UTF-8 string at idx in the #Strings heap.
func heapString(heap []byte, idx uint32) (string, bool) {
	if int(idx) >= len(heap) {
		return "", false
	}
	rest := heap[idx:]
	end := bytes.IndexByte(rest, 0)
	if end < 0 {
		return "", false
	}
	return string(rest[:end]), true
}

// streamName reads a null-terminated stream name padded to the next 4-byte boundary and returns the position
// after it.
func streamName(md []byte, off int) (string, int, bool) {
	if off < 0 || off > len(md) {
		return "", 0, false
	}
	rest := md[off:]
	end := bytes.IndexByte(rest, 0)
	if end < 0 {
		return "", 0, false
	}
	name := string(rest[:end])
	consumed := align4(uint32(end + 1))
	return name, off + int(consumed), true
}

// boundedSlice returns exactly md[off:off+size], or nil when that range is out of bounds. It validates
// rather than clamps (a clamped-to-end slice would silently accept a malformed stream size), computing in
// int64 so off+size cannot overflow.
func boundedSlice(md []byte, off, size uint32) []byte {
	o, s := int64(off), int64(size)
	end := o + s
	if end > int64(len(md)) {
		return nil
	}
	return md[o:end]
}

func align4(n uint32) uint32 { return (n + 3) &^ 3 }

// readRVA maps a virtual address to file bytes and returns at least n bytes starting there.
func readRVA(assembly []byte, sections []*pe.Section, rva, n uint32) ([]byte, error) {
	b, err := readRVAToSectionEnd(assembly, sections, rva)
	if err != nil {
		return nil, err
	}
	if uint32(len(b)) < n {
		return nil, fmt.Errorf("%w: RVA region too small", shared.ErrValidation)
	}
	return b, nil
}

// readRVAToSectionEnd returns the file bytes from rva to the end of its containing section's raw data. All
// arithmetic is in int64 so crafted section values cannot wrap and map the wrong bytes.
func readRVAToSectionEnd(assembly []byte, sections []*pe.Section, rva uint32) ([]byte, error) {
	r := int64(rva)
	for _, s := range sections {
		va := int64(s.VirtualAddress)
		if r < va || r >= va+int64(s.VirtualSize) {
			continue
		}
		delta := r - va
		if delta >= int64(s.Size) { // beyond the raw (on-disk) data of the section
			return nil, fmt.Errorf("%w: RVA past section raw data", shared.ErrValidation)
		}
		fileStart := int64(s.Offset) + delta
		fileEnd := int64(s.Offset) + int64(s.Size)
		if fileStart > fileEnd || fileEnd > int64(len(assembly)) {
			return nil, fmt.Errorf("%w: section bounds out of range", shared.ErrValidation)
		}
		return assembly[fileStart:fileEnd], nil
	}
	return nil, fmt.Errorf("%w: RVA not in any section", shared.ErrValidation)
}
