package jvmreach

import (
	"context"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

const (
	accPublic    = 0x0001
	accPrivate   = 0x0002
	accStatic    = 0x0008
	accNative    = 0x0100
	accInterface = 0x0200
	accAbstract  = 0x0400

	// Tier-2 parses attacker-controlled bytecode in-process. Keep every quantity that can
	// drive allocation or repeated work well below the u2/u4 limits in the class format.
	// A class outside these bounds is skipped by the raise-only analyzer rather than guessed.
	maxTier2ConstantPoolEntries = 16_384
	maxTier2Methods             = 1_024
	maxTier2MethodsTotal        = 250_000
	maxTier2Locals              = 512
	maxTier2LocalSlotsPerClass  = 16_384
	maxTier2CodeBytes           = 65_535 // JVMS code_length ceiling; also caps decoded instructions.
	maxTier2Instructions        = 65_535
	maxTier2PointsToEdges       = 2_048
	maxTier2PointsToTypes       = 32
)

type cpMember struct {
	classIndex uint16
	nameType   uint16
}

type cpNameType struct {
	name uint16
	desc uint16
}

type classModel struct {
	access       uint16
	name         string
	super        string
	interfaces   []string
	staticFields map[memberKey]bool
	methods      map[string]*methodModel
	clinit       string // key of the static initializer, set by classInitializers
	coord        string
	app          bool
	packaging    packaging
}

// memberKey shares the strings of the constant pool: many members can name one long text.
type memberKey struct{ name, desc string }

type methodModel struct {
	owner  string
	name   string
	desc   string
	access uint16
	calls  []callSite
}

// callSite is an instruction that can run a method: an invocation, or a new or static field access,
// which can initialize a class.
type callSite struct {
	opcode          byte
	bootstrap       uint16 // of an invokedynamic
	lambda          bool   // run through the object that an invokedynamic creates
	owner           string
	name            string
	desc            string
	receiverTypes   []string
	receiverUnknown bool
}

type inclusionEdge struct{ from, to int }

type instruction struct {
	off     int
	op      byte
	operand int
	cpIndex uint16
}

type parsedCP struct {
	utf8      map[uint16]string
	classes   map[uint16]uint16
	members   map[uint16]cpMember
	nameTypes map[uint16]cpNameType
	invokedyn map[uint16]uint16 // index into the bootstrap methods
	handles   map[uint16]cpMethodHandle
}

type cpMethodHandle struct {
	kind   byte
	member uint16
}

func parseTier2Class(ctx context.Context, data []byte, coord string, app, pointsTo bool, methodsBudget *int) (*classModel, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c := &cursor{b: data}
	if c.u4() != classMagic {
		return nil, errMalformed
	}
	c.skip(4)
	cpCount := int(c.u2())
	if c.err != nil || cpCount < 1 || cpCount > maxTier2ConstantPoolEntries {
		return nil, errMalformed
	}
	cp := parsedCP{
		utf8:      make(map[uint16]string, cpCount),
		classes:   make(map[uint16]uint16, cpCount/4+1),
		members:   make(map[uint16]cpMember, cpCount/4+1),
		nameTypes: make(map[uint16]cpNameType, cpCount/4+1),
		invokedyn: make(map[uint16]uint16),
		handles:   make(map[uint16]cpMethodHandle),
	}
	for i := 1; i < cpCount; i++ {
		if i&0x3f == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		idx := uint16(i)
		tag := c.u1()
		switch tag {
		case tagUtf8:
			n := int(c.u2())
			cp.utf8[idx] = c.str(n)
		case tagClass:
			cp.classes[idx] = c.u2()
		case tagString, tagMethodType, tagModule, tagPackage:
			c.skip(2)
		case tagInteger, tagFloat:
			c.skip(4)
		case tagFieldref, tagMethodref, tagInterfaceMethodref:
			cp.members[idx] = cpMember{classIndex: c.u2(), nameType: c.u2()}
		case tagNameAndType:
			cp.nameTypes[idx] = cpNameType{name: c.u2(), desc: c.u2()}
		case tagDynamic:
			c.skip(4)
		case tagInvokeDynamic:
			cp.invokedyn[idx] = c.u2()
			c.skip(2)
		case tagMethodHandle:
			cp.handles[idx] = cpMethodHandle{kind: c.u1(), member: c.u2()}
		case tagLong, tagDouble:
			c.skip(8)
			i++
		default:
			return nil, errMalformed
		}
		if c.err != nil {
			return nil, errMalformed
		}
	}
	access := c.u2()
	thisIdx := c.u2()
	superIdx := c.u2()
	m := &classModel{
		access:  access,
		name:    cp.className(thisIdx),
		super:   cp.className(superIdx),
		methods: map[string]*methodModel{},
		coord:   coord,
		app:     app,
	}
	if m.name == "" || c.err != nil {
		return nil, errMalformed
	}
	ifaceSeen := map[string]bool{"": true}
	ifaceCount := int(c.u2())
	for i := 0; i < ifaceCount; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if n := cp.className(c.u2()); !ifaceSeen[n] {
			ifaceSeen[n] = true
			m.interfaces = append(m.interfaces, n)
		}
	}
	fieldCount := int(c.u2())
	for i := 0; i < fieldCount; i++ {
		fieldAccess, name, desc := c.u2(), cp.utf8[c.u2()], cp.utf8[c.u2()]
		if err := skipAttributes(ctx, c); err != nil {
			return nil, err
		}
		if fieldAccess&accStatic != 0 {
			if m.staticFields == nil {
				m.staticFields = map[memberKey]bool{}
			}
			m.staticFields[memberKey{name, desc}] = true
		}
	}
	methodCount := int(c.u2())
	if methodCount > maxTier2Methods || methodsBudget == nil || methodCount > *methodsBudget {
		return nil, errMalformed
	}
	*methodsBudget -= methodCount
	localsBudget := maxTier2LocalSlotsPerClass
	for i := 0; i < methodCount; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		mm, err := parseMethod(ctx, c, cp, m.name, pointsTo, &localsBudget)
		if err != nil {
			return nil, err
		}
		if mm != nil {
			m.methods[methodSig(mm.name, mm.desc)] = mm
		}
	}
	attrs := int(c.u2())
	var bootstraps []byte
	for i := 0; i < attrs; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := cp.utf8[c.u2()]
		n := int(c.u4())
		start := c.off
		c.skip(n)
		if name == "BootstrapMethods" && c.err == nil {
			bootstraps = c.b[start:c.off]
		}
	}
	if c.err != nil {
		return nil, errMalformed
	}
	m.linkLambdas(cp, bootstraps)
	return m, nil
}

// linkLambdas adds to each method the bodies of the lambdas and method references it creates. A body
// can run once its object exists; the call itself is often made by code outside the graph.
func (m *classModel) linkLambdas(cp parsedCP, bootstraps []byte) {
	bodies := map[uint16][]callSite{}
	c := &cursor{b: bootstraps}
	for i, n := 0, int(c.u2()); i < n && c.err == nil; i++ {
		factory := cp.handles[c.u2()]
		var body cpMethodHandle
		for arg, args := 0, int(c.u2()); arg < args && c.err == nil; arg++ {
			// Both LambdaMetafactory methods take the implementation as their second static argument.
			if idx := c.u2(); arg == 1 {
				body = cp.handles[idx]
			}
		}
		if owner, _, _, _ := cp.member(factory.member); owner != "java/lang/invoke/LambdaMetafactory" || c.err != nil {
			continue
		}
		owner, name, desc, ok := cp.member(body.member)
		if !ok {
			continue
		}
		call := callSite{lambda: true, owner: owner, name: name, desc: desc, receiverUnknown: true}
		switch body.kind { // JVMS 5.4.3.5
		case 5:
			call.opcode = 0xb6
		case 6:
			call.opcode = 0xb8
		case 7:
			call.opcode = 0xb7
		case 8:
			bodies[uint16(i)] = []callSite{{lambda: true, opcode: 0xbb, owner: owner}}
			call.opcode = 0xb7
		case 9:
			call.opcode = 0xb9
		default:
			continue
		}
		// A private body is not overridden by a method of the same name in a subclass.
		if own := m.methods[methodSig(name, desc)]; owner == m.name && own != nil && own.access&accPrivate != 0 && own.access&accStatic == 0 {
			call.opcode = 0xb7
		}
		bodies[uint16(i)] = append(bodies[uint16(i)], call)
	}
	for _, method := range m.methods {
		for _, call := range method.calls {
			if call.opcode == 0xba {
				method.calls = append(method.calls, bodies[call.bootstrap]...)
			}
		}
	}
}

func (cp parsedCP) className(idx uint16) string {
	if idx == 0 {
		return ""
	}
	return normalizeClassName(cp.utf8[cp.classes[idx]])
}

func (cp parsedCP) member(idx uint16) (owner, name, desc string, ok bool) {
	mr, ok := cp.members[idx]
	if !ok {
		return "", "", "", false
	}
	nt, ok := cp.nameTypes[mr.nameType]
	if !ok {
		return "", "", "", false
	}
	owner, name, desc = cp.className(mr.classIndex), cp.utf8[nt.name], cp.utf8[nt.desc]
	return owner, name, desc, owner != "" && name != "" && desc != ""
}

func skipAttributes(ctx context.Context, c *cursor) error {
	attrs := int(c.u2())
	for i := 0; i < attrs; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.skip(2)
		c.skip(int(c.u4()))
	}
	if c.err != nil {
		return errMalformed
	}
	return nil
}

func parseMethod(ctx context.Context, c *cursor, cp parsedCP, owner string, pointsTo bool, localsBudget *int) (*methodModel, error) {
	access := c.u2()
	name := cp.utf8[c.u2()]
	desc := cp.utf8[c.u2()]
	attrs := int(c.u2())
	mm := &methodModel{owner: owner, name: name, desc: desc, access: access}
	for i := 0; i < attrs; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attrName := cp.utf8[c.u2()]
		attrLen := int(c.u4())
		if c.err != nil || attrLen < 0 || c.off+attrLen > len(c.b) {
			return nil, errMalformed
		}
		start := c.off
		if attrName == "Code" {
			sub := &cursor{b: c.b[start : start+attrLen]}
			calls, err := parseCode(ctx, sub, cp, access, desc, pointsTo, localsBudget)
			if err != nil || sub.err != nil {
				if err != nil {
					return nil, err
				}
				return nil, errMalformed
			}
			mm.calls = append(mm.calls, calls...)
		}
		c.off = start + attrLen
	}
	if c.err != nil {
		return nil, errMalformed
	}
	return mm, nil
}

func parseCode(ctx context.Context, c *cursor, cp parsedCP, access uint16, desc string, pointsTo bool, localsBudget *int) ([]callSite, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.skip(2)
	maxLocals := int(c.u2())
	codeLen := int(c.u4())
	if c.err != nil || maxLocals > maxTier2Locals || localsBudget == nil || maxLocals > *localsBudget || codeLen < 0 || codeLen > maxTier2CodeBytes || c.off+codeLen > len(c.b) {
		return nil, errMalformed
	}
	*localsBudget -= maxLocals
	code := c.b[c.off : c.off+codeLen]
	c.off += codeLen
	ins, flowSafe, err := decodeInstructions(ctx, code)
	if err != nil {
		return nil, err
	}
	exCount := int(c.u2())
	if exCount > 0 {
		flowSafe = false
	}
	c.skip(exCount * 8)
	attrs := int(c.u2())
	for i := 0; i < attrs; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.skip(2)
		c.skip(int(c.u4()))
	}
	if c.err != nil {
		return nil, errMalformed
	}

	var pts []map[string]bool
	var unknown []bool
	if pointsTo {
		var err error
		pts, unknown, err = localPointsTo(ctx, ins, cp, maxLocals, access, desc, flowSafe)
		if err != nil {
			return nil, err
		}
	}
	calls := make([]callSite, 0, 8)
	for i, in := range ins {
		if i&0x3ff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		switch in.op {
		case 0xb2, 0xb3, 0xb6, 0xb7, 0xb8, 0xb9:
		case 0xba:
			calls = append(calls, callSite{opcode: in.op, bootstrap: cp.invokedyn[in.cpIndex], receiverUnknown: true})
			continue
		case 0xbb:
			calls = append(calls, callSite{opcode: in.op, owner: cp.className(in.cpIndex)})
			continue
		default:
			continue
		}
		owner, name, mdesc, ok := cp.member(in.cpIndex)
		if !ok {
			continue
		}
		cs := callSite{opcode: in.op, owner: owner, name: name, desc: mdesc, receiverUnknown: true}
		if pointsTo && (in.op == 0xb6 || in.op == 0xb9) && flowSafe {
			if local, ok := precedingReceiverLocal(ins, i); ok && local >= 0 && local < maxLocals {
				cs.receiverTypes = sortedSet(pts[local])
				cs.receiverUnknown = unknown[local] || len(cs.receiverTypes) == 0
			}
		}
		calls = append(calls, cs)
	}
	return calls, nil
}

func methodSig(name, desc string) string { return name + "\x00" + desc }

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for v := range m {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func localPointsTo(ctx context.Context, ins []instruction, cp parsedCP, maxLocals int, access uint16, desc string, flowSafe bool) ([]map[string]bool, []bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	pts := make([]map[string]bool, maxLocals)
	unknown := make([]bool, maxLocals)
	for i := range pts {
		if i&0x3f == 0 {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
		}
		pts[i] = map[string]bool{}
	}
	if !flowSafe {
		for i := range unknown {
			unknown[i] = true
		}
		return pts, unknown, nil
	}
	for _, slot := range parameterLocalSlots(access, desc) {
		if slot >= 0 && slot < maxLocals {
			unknown[slot] = true
		}
	}
	var edges []inclusionEdge
	edgeSeen := map[uint32]struct{}{}
	limitHit := false
	for i := 0; i < len(ins); i++ {
		if i&0x3ff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
		}
		cur := ins[i]
		if cur.op >= 0x4b && cur.op <= 0x4e {
			to := int(cur.op - 0x4b)
			class, from, known := storedReferenceSource(ins, i, cp)
			limitHit = applyStoreConstraint(pts, unknown, &edges, edgeSeen, to, class, from, known) || limitHit
		} else if cur.op == 0x3a {
			to := cur.operand
			class, from, known := storedReferenceSource(ins, i, cp)
			limitHit = applyStoreConstraint(pts, unknown, &edges, edgeSeen, to, class, from, known) || limitHit
		}
	}
	if limitHit {
		for i := range unknown {
			unknown[i] = true // lose refinement, then conservatively fall back to CHA.
		}
		return pts, unknown, nil
	}
	// A monotone inclusion graph over n locals converges in at most n propagation rounds.
	for changed, rounds := true, 0; changed && rounds < maxLocals; rounds++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		changed = false
		for edgeIdx, e := range edges {
			if edgeIdx&0xff == 0 {
				if err := ctx.Err(); err != nil {
					return nil, nil, err
				}
			}
			if e.from < 0 || e.from >= maxLocals || e.to < 0 || e.to >= maxLocals {
				continue
			}
			if unknown[e.from] && !unknown[e.to] {
				unknown[e.to] = true
				changed = true
			}
			for typ := range pts[e.from] {
				if len(pts[e.to]) >= maxTier2PointsToTypes && !pts[e.to][typ] {
					unknown[e.to] = true
					continue
				}
				if !pts[e.to][typ] {
					pts[e.to][typ] = true
					changed = true
				}
			}
		}
	}
	return pts, unknown, nil
}

func applyStoreConstraint(pts []map[string]bool, unknown []bool, edges *[]inclusionEdge, edgeSeen map[uint32]struct{}, to int, class string, from int, known bool) (limitHit bool) {
	if to < 0 || to >= len(pts) {
		return false
	}
	switch {
	case class != "":
		if len(pts[to]) < maxTier2PointsToTypes || pts[to][class] {
			pts[to][class] = true
		} else {
			unknown[to] = true
		}
	case from >= 0:
		key := uint32(uint16(from))<<16 | uint32(uint16(to))
		if _, exists := edgeSeen[key]; !exists {
			if len(*edges) >= maxTier2PointsToEdges {
				return true
			}
			edgeSeen[key] = struct{}{}
			*edges = append(*edges, inclusionEdge{from: from, to: to})
		}
	case !known:
		unknown[to] = true
	}
	return false
}

func storedReferenceSource(ins []instruction, storeIdx int, cp parsedCP) (class string, from int, known bool) {
	if storeIdx <= 0 || storeIdx >= len(ins) {
		return "", -1, false
	}
	//nolint:gosec // storeIdx was checked against both slice bounds above.
	cur := ins[storeIdx-1]
	if storeIdx > 1 && cur.op == 0xc0 {
		//nolint:gosec // storeIdx > 1 guarantees the preceding instruction exists.
		cur = ins[storeIdx-2]
	}
	if local, ok := aloadLocal(cur); ok {
		return "", local, true
	}
	if storeIdx >= 3 {
		window := ins[storeIdx-3 : storeIdx]
		if window[0].op == 0xbb && window[1].op == 0x59 && window[2].op == 0xb7 {
			allocated := cp.className(window[0].cpIndex)
			owner, name, _, ok := cp.member(window[2].cpIndex)
			if ok && name == "<init>" && allocated != "" && owner == allocated {
				return allocated, -1, true
			}
		}
	}
	return "", -1, false
}

func precedingReceiverLocal(ins []instruction, callIdx int) (int, bool) {
	if callIdx <= 0 || callIdx >= len(ins) {
		return 0, false
	}
	//nolint:gosec // callIdx was checked against both slice bounds above.
	cur := ins[callIdx-1]
	if callIdx > 1 && cur.op == 0xc0 {
		//nolint:gosec // callIdx > 1 guarantees the preceding instruction exists.
		cur = ins[callIdx-2]
	}
	return aloadLocal(cur)
}

func aloadLocal(in instruction) (int, bool) {
	switch {
	case in.op == 0x19:
		return in.operand, true
	case in.op >= 0x2a && in.op <= 0x2d:
		return int(in.op - 0x2a), true
	default:
		return 0, false
	}
}

func parameterLocalSlots(access uint16, desc string) []int {
	var out []int
	slot := 0
	if access&accStatic == 0 {
		out = append(out, 0)
		slot = 1
	}
	if len(desc) == 0 || desc[0] != '(' {
		return out
	}
	for i := 1; i < len(desc) && desc[i] != ')'; {
		out = append(out, slot)
		switch desc[i] {
		case 'J', 'D':
			slot += 2
			i++
		case 'L':
			slot++
			if end := strings.IndexByte(desc[i:], ';'); end >= 0 {
				i += end + 1
			} else {
				return out
			}
		case '[':
			slot++
			for i < len(desc) && desc[i] == '[' {
				i++
			}
			if i < len(desc) && desc[i] == 'L' {
				if end := strings.IndexByte(desc[i:], ';'); end >= 0 {
					i += end + 1
				} else {
					return out
				}
			} else {
				i++
			}
		default:
			slot++
			i++
		}
	}
	return out
}

func decodeInstructions(ctx context.Context, code []byte) ([]instruction, bool, error) {
	var out []instruction
	flowSafe := true
	for off := 0; off < len(code); {
		if off&0x3ff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, false, err
			}
		}
		if len(out) >= maxTier2Instructions {
			return nil, false, errMalformed
		}
		op := code[off]
		in := instruction{off: off, op: op, operand: -1}
		length, err := instructionLength(code, off)
		if err != nil || length <= 0 || off+length > len(code) {
			return nil, false, fmt.Errorf("%w: malformed bytecode at %d", errMalformed, off)
		}
		switch op {
		case 0x19, 0x3a:
			in.operand = int(code[off+1])
		case 0x12:
			in.cpIndex = uint16(code[off+1])
		case 0x13, 0x14, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbd, 0xc0, 0xc1:
			in.cpIndex = binary.BigEndian.Uint16(code[off+1 : off+3])
		}
		if isControlTransfer(op) {
			flowSafe = false
		}
		out = append(out, in)
		off += length
	}
	return out, flowSafe, nil
}

func isControlTransfer(op byte) bool {
	return (op >= 0x99 && op <= 0xa9) || op == 0xaa || op == 0xab || op == 0xc6 || op == 0xc7 || op == 0xc8 || op == 0xc9
}

func instructionLength(code []byte, off int) (int, error) {
	op := code[off]
	switch op {
	case 0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3a, 0xa9, 0xbc:
		return 2, nil
	case 0x11, 0x13, 0x14, 0x84,
		0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8,
		0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xbb, 0xbd, 0xc0, 0xc1, 0xc6, 0xc7:
		return 3, nil
	case 0xc5:
		return 4, nil
	case 0xb9, 0xba, 0xc8, 0xc9:
		return 5, nil
	case 0xaa:
		pad := (4 - ((off + 1) & 3)) & 3
		base := off + 1 + pad
		if base+12 > len(code) {
			return 0, errMalformed
		}
		low := int32(binary.BigEndian.Uint32(code[base+4 : base+8]))
		high := int32(binary.BigEndian.Uint32(code[base+8 : base+12]))
		if high < low || int64(high)-int64(low) > 1_000_000 {
			return 0, errMalformed
		}
		return 1 + pad + 12 + int(high-low+1)*4, nil
	case 0xab:
		pad := (4 - ((off + 1) & 3)) & 3
		base := off + 1 + pad
		if base+8 > len(code) {
			return 0, errMalformed
		}
		n := int32(binary.BigEndian.Uint32(code[base+4 : base+8]))
		if n < 0 || n > 1_000_000 {
			return 0, errMalformed
		}
		return 1 + pad + 8 + int(n)*8, nil
	case 0xc4:
		if off+2 > len(code) {
			return 0, errMalformed
		}
		if code[off+1] == 0x84 {
			return 6, nil
		}
		return 4, nil
	default:
		return 1, nil
	}
}
