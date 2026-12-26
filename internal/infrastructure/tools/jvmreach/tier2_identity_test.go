package jvmreach

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
)

// The identity panel is a benign bytecode fixture: one Maven library with three overloads of
// decode, a second Codec class in another package of the same jar, and three application roots of
// different categories. It checks that a supplied descriptor selects exactly one overload on the
// named owner, that a missing or unusable descriptor or an unmatched owner package is reported as
// approximate, and that the reported witness does not depend on class order.
const (
	identityLibPURL = "pkg:maven/com.lib/codec@1.0"
	codecOwner      = "com/lib/Codec"
	otherCodecOwner = "other/lib/Codec"
	innerOwner      = "com/lib/Inner"
)

func TestTier2DescriptorIdentityPanel(t *testing.T) {
	const (
		mainFrame   = "com.demo.App.main([Ljava/lang/String;)V [" + rootApplicationMain + "]"
		hiddenFrame = "com.demo.Hidden.main([Ljava/lang/String;)V [" + rootNonPublicMain + "]"
		workerFrame = "com.demo.Worker.run()V [" + rootApplicationMethod + "]"
		innerFrame  = "com.lib.Inner.helper()V"
		mavenTag    = " [maven com.lib:codec]"
	)
	exact := " [" + identityExact + "]"
	noDesc := " [" + identityNameOnlyNoDescriptor + "]"
	undeclared := " [" + identityNameOnlyUndeclared + "]"
	ownerUnmatched := " [" + identityOwnerUnmatched + "]"

	// Exact-descriptor labels.
	exactPanel := []identityLabel{
		{"com.lib.Codec.decode(Ljava/lang/String;)V", []string{mainFrame, "com.lib.Codec.decode(Ljava/lang/String;)V" + mavenTag + exact}},
		{"com.lib.Codec.decode(I)V", []string{mainFrame, innerFrame, "com.lib.Codec.decode(I)V" + mavenTag + exact}},
		{"com.lib.Codec.verify(J)Z", []string{workerFrame, "com.lib.Codec.verify(J)Z" + mavenTag + exact}},
		// Same simple class name and descriptor in another package: each owner is exact on its own.
		// com.lib's decode(I)V stays on its longer witness although other.lib's is shorter.
		{"other.lib.Codec.decode(I)V", []string{mainFrame, "other.lib.Codec.decode(I)V" + mavenTag + exact}},
		// A public static main is a Java 8 launcher entry; a private static main is not.
		{"com.lib.Codec.inspect()V", []string{hiddenFrame, "com.lib.Codec.inspect()V" + mavenTag + exact}},
		// Same owner and name as two reached overloads, but this overload is never called.
		{"com.lib.Codec.decode([B)V", nil},
		{"com.lib.Codec.encode()V", nil},
	}
	// Name-only control: no subject here may be labelled exact.
	namePanel := []identityLabel{
		{"com.lib.Codec.decode", []string{mainFrame, "com.lib.Codec.decode(Ljava/lang/String;)V" + mavenTag + noDesc}},
		{"com.lib.Codec.decode(String)", []string{mainFrame, "com.lib.Codec.decode(Ljava/lang/String;)V" + mavenTag + noDesc}},
		{"com.lib.Codec.decode(Ljava/lang/Long;)V", []string{mainFrame, "com.lib.Codec.decode(Ljava/lang/String;)V" + mavenTag + undeclared}},
		{"com.lib.Codec.encode", nil},
		// Two reached overloads with equal-length witnesses: the pick must not depend on map order.
		{"com.lib.Codec.parse", []string{mainFrame, "com.lib.Codec.parse(I)V" + mavenTag + noDesc}},
		// The tail and descriptor match com.lib.Codec.verify(J)Z, but the subject names another
		// package. Equal descriptors on a different owner are not an exact identity.
		{"other.lib.Codec.verify(J)Z", []string{workerFrame, "com.lib.Codec.verify(J)Z" + mavenTag + ownerUnmatched}},
		// Neither owner matches; the shorter of the two decode(I)V matches is reported, still
		// approximate, although the decode(String) overload is as short and sorts first.
		{"org.x.Codec.decode(I)V", []string{mainFrame, "other.lib.Codec.decode(I)V" + mavenTag + ownerUnmatched}},
		// Neither owner nor descriptor matches; the name-only pick is kept rather than dropped.
		{"org.x.Codec.decode(J)V", []string{mainFrame, "com.lib.Codec.decode(Ljava/lang/String;)V" + mavenTag + ownerUnmatched}},
	}

	var runs [][]identityLabel
	for run := 0; run < 20; run++ {
		reversed := run%2 == 1
		root := writeIdentityFixture(t, reversed)
		for _, panel := range [][]identityLabel{exactPanel, namePanel} {
			subjects := make([]string, len(panel))
			for i, l := range panel {
				subjects[i] = identityLibPURL + tier2SubjectSeparator + l.symbol
			}
			analysis, err := NewTier2(false).Analyze(context.Background(), root, subjects)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string][]string{}
			for _, r := range analysis.Results {
				if !r.Reachable {
					t.Fatalf("raise-only analyzer returned a negative result: %+v", r)
				}
				got[r.Symbol] = r.Path
			}
			observed := make([]identityLabel, 0, len(panel))
			for i, l := range panel {
				path, reported := got[subjects[i]]
				if l.path == nil {
					if reported {
						t.Errorf("reversed=%v %s: reported %q, want no result", reversed, l.symbol, path)
					}
				} else if !reflect.DeepEqual(path, l.path) {
					t.Errorf("reversed=%v %s:\n got %q\nwant %q", reversed, l.symbol, path, l.path)
				}
				observed = append(observed, identityLabel{symbol: l.symbol, path: path})
			}
			if len(got) != countReported(panel) {
				t.Errorf("reversed=%v: %d results, want %d", reversed, len(got), countReported(panel))
			}
			runs = append(runs, observed)
		}
	}
	for i := 2; i < len(runs); i++ {
		if !reflect.DeepEqual(runs[i], runs[i%2]) {
			t.Fatalf("class order changed the witness:\n%+v\n%+v", runs[i], runs[i%2])
		}
	}
}

func TestSubjectDescriptor(t *testing.T) {
	for _, tc := range []struct {
		symbol string
		want   string
		ok     bool
	}{
		{"a.B.m(Ljava/lang/String;)V", "(Ljava/lang/String;)V", true},
		{"a.B.m()V", "()V", true},
		{"a.B.m([[I[Ljava/util/List;J)[B", "([[I[Ljava/util/List;J)[B", true},
		{"a.B.m(IJ)Ljava/lang/Object;", "(IJ)Ljava/lang/Object;", true},
		{"a.B.m", "", false},
		{"a.B.m(String)", "", false},
		{"a.B.m(java.lang.String)", "", false},
		{"a.B.m(Ljava.lang.String;)V", "", false},
		{"a.B.m(L;)V", "", false},
		{"a.B.m(I)", "", false},
		{"a.B.m(I)VV", "", false},
		{"a.B.m(V)V", "", false},
		{"a.B.m(I", "", false},
		{"a.B.m(Ljava/lang/String)V", "", false},
	} {
		got, ok := subjectDescriptor(tc.symbol)
		if got != tc.want || ok != tc.ok {
			t.Errorf("subjectDescriptor(%q) = %q, %v; want %q, %v", tc.symbol, got, ok, tc.want, tc.ok)
		}
	}
}

// identityLabel is one panel subject and its expected witness; a nil path means no result.
type identityLabel struct {
	symbol string
	path   []string
}

func countReported(panel []identityLabel) int {
	n := 0
	for _, l := range panel {
		if l.path != nil {
			n++
		}
	}
	return n
}

type fixtureCall struct{ owner, name, desc string }

type fixtureMethod struct {
	name, desc string
	access     uint16
	calls      []fixtureCall
}

// writeIdentityFixture lays out target/classes plus one Maven jar. reversed swaps the on-disk walk
// order of the application classes and the entry order inside the jar.
func writeIdentityFixture(t *testing.T, reversed bool) string {
	t.Helper()
	const accPrivate = 0x0002
	codecDecodeString := fixtureCall{codecOwner, "decode", "(Ljava/lang/String;)V"}
	app := buildFixtureClass("com/demo/App", []fixtureMethod{
		{"main", "([Ljava/lang/String;)V", accPublic | accStatic, []fixtureCall{
			codecDecodeString, {innerOwner, "helper", "()V"}, {codecOwner, "parse", "(J)V"}, {codecOwner, "parse", "(I)V"},
			{otherCodecOwner, "decode", "(I)V"},
		}},
	})
	hidden := buildFixtureClass("com/demo/Hidden", []fixtureMethod{
		{"main", "([Ljava/lang/String;)V", accPrivate | accStatic, []fixtureCall{{codecOwner, "inspect", "()V"}}},
	})
	worker := buildFixtureClass("com/demo/Worker", []fixtureMethod{
		{"run", "()V", accPublic, []fixtureCall{{innerOwner, "helper", "()V"}, {codecOwner, "verify", "(J)Z"}}},
	})
	codec := buildFixtureClass(codecOwner, []fixtureMethod{
		{"decode", "(Ljava/lang/String;)V", accPublic | accStatic, nil},
		{"decode", "([B)V", accPublic | accStatic, nil},
		{"decode", "(I)V", accPublic | accStatic, nil},
		{"encode", "()V", accPublic | accStatic, nil},
		{"verify", "(J)Z", accPublic | accStatic, nil},
		{"parse", "(I)V", accPublic | accStatic, nil},
		{"parse", "(J)V", accPublic | accStatic, nil},
		{"inspect", "()V", accPublic | accStatic, nil},
	})
	otherCodec := buildFixtureClass(otherCodecOwner, []fixtureMethod{
		{"decode", "(I)V", accPublic | accStatic, nil},
	})
	inner := buildFixtureClass(innerOwner, []fixtureMethod{
		{"helper", "()V", accPublic | accStatic, []fixtureCall{{codecOwner, "decode", "(I)V"}}},
	})

	root := filepath.Join(t.TempDir(), "target")
	first, second := app, worker
	if reversed {
		first, second = worker, app
	}
	writeFixtureFile(t, filepath.Join(root, "classes", "a", "First.class"), first)
	writeFixtureFile(t, filepath.Join(root, "classes", "z", "Second.class"), second)
	writeFixtureFile(t, filepath.Join(root, "classes", "m", "Hidden.class"), hidden)

	entries := []struct {
		name string
		data []byte
	}{
		{"META-INF/maven/com.lib/codec/pom.properties", []byte("groupId=com.lib\nartifactId=codec\nversion=1.0\n")},
		{"com/lib/Codec.class", codec},
		{"com/lib/Inner.class", inner},
		{"other/lib/Codec.class", otherCodec},
	}
	if reversed {
		entries[1], entries[3] = entries[3], entries[1]
	}
	jarPath := filepath.Join(root, "dependency", "codec-1.0.jar")
	if err := os.MkdirAll(filepath.Dir(jarPath), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(jarPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return root
}

func writeFixtureFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// buildFixtureClass emits a minimal Java 8 class file whose methods invoke each call with
// invokestatic and return. The analyzer reads only the constant pool, method table and code.
func buildFixtureClass(name string, methods []fixtureMethod) []byte {
	var pool [][]byte
	index := map[string]int{}
	add := func(key string, entry []byte) int {
		if i, ok := index[key]; ok {
			return i
		}
		pool = append(pool, entry)
		index[key] = len(pool)
		return len(pool)
	}
	utf8 := func(s string) int {
		e := appendTier2U2([]byte{tagUtf8}, len(s))
		return add("u:"+s, append(e, s...))
	}
	class := func(n string) int {
		return add("c:"+n, appendTier2U2([]byte{tagClass}, utf8(n)))
	}
	methodRef := func(c fixtureCall) int {
		nat := add("n:"+c.name+c.desc, appendTier2U2(appendTier2U2([]byte{tagNameAndType}, utf8(c.name)), utf8(c.desc)))
		return add("m:"+c.owner+"."+c.name+c.desc, appendTier2U2(appendTier2U2([]byte{tagMethodref}, class(c.owner)), nat))
	}

	thisIdx, superIdx, codeIdx := class(name), class("java/lang/Object"), utf8("Code")
	var body []byte
	body = appendTier2U2(body, 0x0021) // public super
	body = appendTier2U2(body, thisIdx)
	body = appendTier2U2(body, superIdx)
	body = appendTier2U2(body, 0) // interfaces
	body = appendTier2U2(body, 0) // fields
	body = appendTier2U2(body, len(methods))
	for _, m := range methods {
		var code []byte
		for _, c := range m.calls {
			code = appendTier2U2(append(code, 0xb8), methodRef(c))
		}
		code = append(code, 0xb1)
		var attr []byte
		attr = appendTier2U2(attr, 8) // max_stack
		attr = appendTier2U2(attr, 8) // max_locals
		attr = appendTier2U4(attr, uint32(len(code)))
		attr = append(attr, code...)
		attr = appendTier2U2(attr, 0) // exception table
		attr = appendTier2U2(attr, 0) // attributes
		body = appendTier2U2(body, int(m.access))
		body = appendTier2U2(body, utf8(m.name))
		body = appendTier2U2(body, utf8(m.desc))
		body = appendTier2U2(body, 1)
		body = appendTier2U2(body, codeIdx)
		body = appendTier2U4(body, uint32(len(attr)))
		body = append(body, attr...)
	}
	body = appendTier2U2(body, 0) // class attributes

	out := appendTier2U4(nil, classMagic)
	out = appendTier2U2(out, 0)  // minor
	out = appendTier2U2(out, 52) // major
	out = appendTier2U2(out, len(pool)+1)
	for _, e := range pool {
		out = append(out, e...)
	}
	return append(out, body...)
}

// chainPrev builds a BFS predecessor chain of n frames ending at target, rooted at a frame with no
// predecessor. Frame names carry the prefix so two chains never share a node.
func chainPrev(prev map[string]string, prefix, target string, n int) {
	cur := target
	for i := 1; i < n; i++ {
		next := prefix + ".f" + strconv.Itoa(i) + "()V"
		prev[cur] = next
		cur = next
	}
}

func TestPathPickRanksFullDepthAcrossDisplayCap(t *testing.T) {
	const targetA, targetZ = "a.A.m()V", "z.Z.m()V"
	for _, tc := range []struct {
		name           string
		depthA, depthZ int
		want           string
		wantDepth      int
		wantKeys       int
	}{
		// Both cross the cap. A sorts first lexically but is longer, so Z must win on full depth.
		{"both truncated", 131, 129, targetZ, 129, maxTier2PathFrames},
		// Z is a complete witness exactly at the cap; A is longer and truncated to the same length.
		{"complete beats truncated", 130, maxTier2PathFrames, targetZ, maxTier2PathFrames, maxTier2PathFrames},
		// Equal full depth still breaks the tie on the method key.
		{"equal depth tie", 129, 129, targetA, 129, maxTier2PathFrames},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := map[string]string{}
			chainPrev(prev, "a", targetA, tc.depthA)
			chainPrev(prev, "z", targetZ, tc.depthZ)
			keysA, _, depthA := methodKeyPath(prev, targetA)
			keysZ, _, depthZ := methodKeyPath(prev, targetZ)
			if depthA != tc.depthA || depthZ != tc.depthZ {
				t.Fatalf("depths = %d, %d; want %d, %d", depthA, depthZ, tc.depthA, tc.depthZ)
			}
			if len(keysA) > maxTier2PathFrames || len(keysZ) > maxTier2PathFrames {
				t.Fatalf("display keys exceed cap: %d, %d", len(keysA), len(keysZ))
			}
			for _, order := range [][2]string{{targetA, targetZ}, {targetZ, targetA}} {
				var pick pathPick
				for _, m := range order {
					if m == targetA {
						pick.consider(m, rootApplicationMethod, keysA, depthA)
					} else {
						pick.consider(m, rootApplicationMethod, keysZ, depthZ)
					}
				}
				if pick.method != tc.want || pick.depth != tc.wantDepth || len(pick.keys) != tc.wantKeys {
					t.Fatalf("order %v: pick = %s depth %d keys %d; want %s depth %d keys %d",
						order, pick.method, pick.depth, len(pick.keys), tc.want, tc.wantDepth, tc.wantKeys)
				}
				if last := pick.keys[len(pick.keys)-1]; last != tc.want {
					t.Fatalf("display path ends at %s; want the target %s", last, tc.want)
				}
			}
		})
	}
}
