package jvmreach

import (
	"archive/zip"
	"bytes"
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fixtureJar packs classes with one Maven descriptor per "group:artifact" coordinate.
func fixtureJar(t *testing.T, coords []string, classes ...fixtureClass) []byte {
	t.Helper()
	var jar bytes.Buffer
	zw := zip.NewWriter(&jar)
	add := func(name string, data []byte) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	for _, coord := range coords {
		group, artifact, _ := strings.Cut(coord, ":")
		add("META-INF/maven/"+group+"/"+artifact+"/pom.properties", []byte("groupId="+group+"\nartifactId="+artifact+"\n"))
	}
	for _, c := range classes {
		add(c.name+".class", buildFixtureClass(c.name, c.methods))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return jar.Bytes()
}

func TestTier2DuplicateClassOwnership(t *testing.T) {
	const (
		public    = accPublic | accStatic
		coreOwner = "com/core/Core"
		appMain   = "com.demo.App.main([Ljava/lang/String;)V"
		coreRun   = "com.core.Core.run()V"
		apiSolo   = "com.lib.Api.solo()V"
		ctlGet    = "com.demo.Ctl.get()V"
	)
	class := func(name, method, desc string, calls ...fixtureCall) fixtureClass {
		return fixtureClass{name, []fixtureMethod{{method, desc, public, calls}}}
	}
	solo := fixtureCall{apiOwner, "solo", "()V"}
	app := class(rootAppOwner, "main", mainDesc, solo)
	coreApp := class(rootAppOwner, "main", mainDesc, fixtureCall{coreOwner, "run", "()V"})
	core := class(coreOwner, "run", "()V", solo)
	api := class(apiOwner, "solo", "()V")
	appTest := class("com/demo/AppTest", "check", "()V", solo)

	module := fixtureClass{"module-info", nil}

	appCoord, coreCoord, apiCoord := []string{"com.demo:app"}, []string{"com.demo:core"}, []string{"com.lib:api"}
	loose := func(c fixtureClass) []byte { return buildFixtureClass(c.name, c.methods) }
	direct := []string{appMain, apiSolo}
	viaCore := []string{appMain, coreRun, apiSolo}

	for _, tc := range []struct {
		name    string
		files   map[string][]byte
		entries []string
		path    []string
	}{
		{"packaged module", map[string][]byte{
			"target/app-1.0.jar":                fixtureJar(t, appCoord, app),
			"target/classes/com/demo/App.class": loose(app),
			"target/dependency/api-1.0.jar":     fixtureJar(t, apiCoord, api),
		}, []string{appMain}, direct},
		{"copy of a sibling module comes first", map[string][]byte{
			"app/target/app-1.0.jar":                        fixtureJar(t, appCoord, coreApp),
			"app/target/classes/com/demo/App.class":         loose(coreApp),
			"app/target/dependency/api-1.0.jar":             fixtureJar(t, apiCoord, api),
			"app/target/dependency/core-1.0-20250101.1.jar": fixtureJar(t, coreCoord, core),
			"core/target/classes/com/core/Core.class":       loose(core),
			"core/target/core-1.0.jar":                      fixtureJar(t, coreCoord, core),
		}, []string{coreRun, appMain}, viaCore},
		{"copy of a sibling module without a coordinate", map[string][]byte{
			"app[1]/build/classes/java/main/com/demo/App.class":   loose(coreApp),
			"app[1]/build/install/app/lib/api-1.0.jar":            fixtureJar(t, apiCoord, api),
			"app[1]/build/install/app/lib/core.jar":               fixtureJar(t, nil, core),
			"core[1]/build/classes/java/main/com/core/Core.class": loose(core),
			"core[1]/build/libs/core.jar":                         fixtureJar(t, nil, core),
		}, []string{coreRun, appMain}, viaCore},
		{"library bundled into the packaged module", map[string][]byte{
			"target/app-1.0.jar":                fixtureJar(t, []string{"com.demo:app", "com.lib:api"}, app, api),
			"target/classes/com/demo/App.class": loose(app),
			"target/dependency/api-1.0.jar":     fixtureJar(t, apiCoord, api),
		}, []string{appMain}, direct},
		// The bundled archive names the library first; that must not make the library's own archive a
		// build output, or its copy in the classes directory would replace it.
		{"library unpacked into the classes directory", map[string][]byte{
			"lib/api-1.0.jar":                   fixtureJar(t, apiCoord, api),
			"target/app-1.0.jar":                fixtureJar(t, []string{"com.lib:api", "com.demo:app"}, app, api),
			"target/classes/com/lib/Api.class":  loose(api),
			"target/classes/com/demo/App.class": loose(app),
		}, []string{appMain}, direct},
		{"Gradle archive that carries only the descriptor of a bundled library", map[string][]byte{
			"lib/api-1.0.jar": fixtureJar(t, apiCoord, api),
			"service/build/classes/java/main/com/demo/App.class": loose(app),
			"service/build/classes/java/main/com/lib/Api.class":  loose(api),
			"service/build/libs/app-all.jar":                     fixtureJar(t, apiCoord, app, api),
		}, []string{appMain}, direct},
		{"Maven archive that carries only the descriptor of a bundled library", map[string][]byte{
			"lib/api-1.0.jar":                   fixtureJar(t, apiCoord, api),
			"lib/uber-1.0.jar":                  fixtureJar(t, []string{"com.other:uber"}, api),
			"target/app-1.0.jar":                fixtureJar(t, apiCoord, app, api),
			"target/classes/com/demo/App.class": loose(app),
		}, []string{appMain}, direct},
		{"library copied next to the module's archive", map[string][]byte{
			"build/classes/java/main/com/demo/App.class": loose(app),
			"build/libs/api-1.0.jar":                     fixtureJar(t, apiCoord, api),
			"build/libs/app.jar":                         fixtureJar(t, nil, app),
			"lib/uber-1.0.jar":                           fixtureJar(t, []string{"com.other:uber"}, api),
		}, []string{appMain}, direct},
		{"library with the file name of a module's archive", map[string][]byte{
			"build/classes/java/main/com/demo/App.class": loose(app),
			"build/libs/api-1.0.jar":                     fixtureJar(t, nil, app),
			"lib/api-1.0.jar":                            fixtureJar(t, apiCoord, api),
			"lib/uber-1.0.jar":                           fixtureJar(t, []string{"com.other:uber"}, api),
		}, []string{appMain}, direct},
		{"copy of a bundled archive comes first", map[string][]byte{
			"docker/app.jar":                    fixtureJar(t, []string{"com.demo:app", "com.lib:api"}, app, api),
			"target/app.jar":                    fixtureJar(t, []string{"com.demo:app", "com.lib:api"}, app, api),
			"target/classes/com/demo/App.class": loose(app),
			"target/dependency/api-1.0.jar":     fixtureJar(t, apiCoord, api),
		}, []string{appMain}, direct},
		{"module of the project that is the vulnerable package", map[string][]byte{
			"api/target/api-1.0.jar":                fixtureJar(t, apiCoord, api),
			"api/target/classes/com/lib/Api.class":  loose(api),
			"app/target/classes/com/demo/App.class": loose(app),
			"app/target/dependency/api-1.0.jar":     fixtureJar(t, apiCoord, api),
		}, []string{appMain, apiSolo}, direct},
		{"archive that bundles a module comes first", map[string][]byte{
			"app/target/app-1.0.jar":                fixtureJar(t, []string{"com.demo:app", "com.lib:api"}, app, api),
			"app/target/classes/com/demo/App.class": loose(app),
			"lib/target/api-1.0.jar":                fixtureJar(t, apiCoord, api),
			"lib/target/classes/com/lib/Api.class":  loose(api),
		}, []string{appMain, apiSolo}, direct},
		{"module of the project called from a class without main", map[string][]byte{
			"api/target/api-1.0.jar":                fixtureJar(t, apiCoord, api),
			"api/target/classes/com/lib/Api.class":  loose(api),
			"app/target/classes/com/demo/Ctl.class": loose(class("com/demo/Ctl", "get", "()V", solo)),
		}, []string{ctlGet, apiSolo}, []string{ctlGet, apiSolo}},
		{"library in the build directory that is also unpacked", map[string][]byte{
			"target/api-1.0.jar":                fixtureJar(t, apiCoord, api),
			"target/classes/com/lib/Api.class":  loose(api),
			"target/classes/com/demo/App.class": loose(app),
		}, []string{appMain, apiSolo}, direct},
		{"modular library in the build directory of a modular project", map[string][]byte{
			"target/api-1.0.jar":                fixtureJar(t, apiCoord, module, api),
			"target/classes/module-info.class":  loose(module),
			"target/classes/com/demo/App.class": loose(app),
			"target/uber-1.0.jar":               fixtureJar(t, []string{"com.other:uber"}, api),
		}, []string{appMain}, direct},
		{"test archive", map[string][]byte{
			"target/app-1.0-tests.jar":                   fixtureJar(t, appCoord, appTest),
			"target/app-1.0.jar":                         fixtureJar(t, appCoord, app),
			"target/classes/com/demo/App.class":          loose(app),
			"target/dependency/api-1.0.jar":              fixtureJar(t, apiCoord, api),
			"target/test-classes/com/demo/AppTest.class": loose(appTest),
		}, []string{appMain}, direct},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for path, data := range tc.files {
				writeFixtureFile(t, filepath.Join(root, filepath.FromSlash(path)), data)
			}
			right := rootLibPURL + tier2SubjectSeparator + apiSolo
			// Neither the library's method nor the application's own code is a method of the packaged app.
			const appPackage = "pkg:maven/com.demo/app@1.0" + tier2SubjectSeparator
			analysis, err := NewTier2(false).Analyze(context.Background(), root, []string{appPackage + apiSolo, appPackage + appMain, right})
			if err != nil {
				t.Fatal(err)
			}
			entries := make([]string, len(analysis.Entrypoints))
			for i, key := range analysis.Entrypoints {
				entries[i] = displayMethod(key)
			}
			if !reflect.DeepEqual(entries, tc.entries) {
				t.Errorf("entrypoints = %q, want %q", entries, tc.entries)
			}
			if len(analysis.Results) != 1 || analysis.Results[0].Symbol != right {
				t.Fatalf("results = %+v, want only the library's package", analysis.Results)
			}
			// An assumed entry may be nearer, but main is preferred, so every path starts there.
			path := analysis.Results[0].Path
			for i := range path {
				path[i], _, _ = strings.Cut(path[i], " [")
			}
			if !reflect.DeepEqual(path, tc.path) {
				t.Errorf("path = %q, want %q", path, tc.path)
			}
		})
	}
}

// An archive that bundles a library can name only that library, which says nothing about the project's own classes.
func TestTier2BundledDescriptorDoesNotNameProjectClasses(t *testing.T) {
	method := func(owner, name, desc string, calls ...fixtureCall) fixtureClass {
		return fixtureClass{owner, []fixtureMethod{{name, desc, accPublic | accStatic, calls}}}
	}
	const ownAPI = "com/demo/Api"
	app := method(rootAppOwner, "main", mainDesc, fixtureCall{ownAPI, "solo", "()V"})
	own := method(ownAPI, "solo", "()V")
	lib := method(apiOwner, "solo", "()V")
	files := map[string][]byte{
		"app/target/app-1.0.jar":                fixtureJar(t, []string{"com.lib:api"}, app, own, lib),
		"app/target/classes/com/demo/App.class": buildFixtureClass(app.name, app.methods),
		"app/target/classes/com/demo/Api.class": buildFixtureClass(own.name, own.methods),
	}
	for _, layout := range []string{"library", "library is a module", "copy with another name comes first"} {
		switch layout {
		case "library is a module":
			files["api/target/api-1.0.jar"] = fixtureJar(t, []string{"com.lib:api"}, lib)
			files["api/target/classes/com/lib/Api.class"] = buildFixtureClass(lib.name, lib.methods)
		case "copy with another name comes first":
			files["a/service.jar"] = files["app/target/app-1.0.jar"]
		}
		root := t.TempDir()
		for path, data := range files {
			writeFixtureFile(t, filepath.Join(root, filepath.FromSlash(path)), data)
		}
		analysis, err := NewTier2(false).Analyze(context.Background(), root, []string{rootLibPURL + tier2SubjectSeparator + "com.lib.Api.solo"})
		if err != nil {
			t.Fatal(err)
		}
		if len(analysis.Entrypoints) < 2 || len(analysis.Results) != 0 {
			t.Errorf("%s: entrypoints = %q, results = %+v, want the project's methods and no result", layout, analysis.Entrypoints, analysis.Results)
		}
	}
}
