package reachbench

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/symbolcanon"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/srcimports"
	measurement "github.com/KKloudTarus/synapse-ce/internal/usecase/reachbench"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/symreach"
)

// A C/C++ subject the source may call through a reference the scanner could not qualify is measured as
// conditionally reachable, not as absent: the missing compiler information stays visible end to end.
func TestCppUnresolvedReferenceReadsUnknownNotUnreached(t *testing.T) {
	dir := t.TempDir()
	source := "#include <curl/curl.h>\n" +
		"using namespace curl;\n" +
		"void run(void* h) {\n" +
		"  curl::easy::Session s;\n" +
		"  s.setopt();\n" + // proven: receiver bound to a qualified type
		"  auto pool = make_pool();\n" +
		"  pool.close();\n" + // unknown receiver type
		"  s.opts.apply();\n" + // member reached through another member
		"  perform(h);\n" + // only `using namespace curl` resolves this
		"}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.cpp"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	cSource := "#include <zlib.h>\nint stop(z_stream *s) { (void)deflateEnd(s); return inflateInit(s); }\n"
	if err := os.WriteFile(filepath.Join(dir, "stop.c"), []byte(cSource), 0o600); err != nil {
		t.Fatal(err)
	}
	analyzer, err := symreach.New("conan", symbolcanon.Cpp, srcimports.NewCppSymbolScanner())
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		subject string
		want    measurement.Outcome
	}{
		{"proven reference", "curl::easy::Session::setopt", measurement.OutcomeReachable},
		{"behind an unknown receiver", "curl::easy::Pool::close", measurement.OutcomeConditionallyReachable},
		{"behind a chained member", "curl::easy::Options::apply", measurement.OutcomeConditionallyReachable},
		{"behind a using-directive", "curl::easy::perform", measurement.OutcomeConditionallyReachable},
		{"same name outside the opened namespace", "boost::asio::perform", measurement.OutcomeNoAnalysis},
		{"C function from a header", "deflateEnd", measurement.OutcomeConditionallyReachable},
		{"function behind a header macro", "inflateInit_", measurement.OutcomeConditionallyReachable},
		{"C function never called", "crc32", measurement.OutcomeNoAnalysis},
		{"never called by any name", "curl::easy::Session::cleanup", measurement.OutcomeNoAnalysis},
	} {
		t.Run(tc.name, func(t *testing.T) {
			analysis, err := analyzer.Analyze(context.Background(), dir, []string{tc.subject})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range analysis.Results {
				if r.Reachable && tc.want != measurement.OutcomeReachable {
					t.Fatalf("%s became reachable from an unresolved reference", tc.subject)
				}
			}
			coverage := coverageFromRecordedAnalysis([]string{tc.subject}, analysis, coverageAnswersRequestedSymbols)
			if got := outcomeFromRecordedAnalysis(coverage, analysis); got != tc.want {
				t.Fatalf("outcome = %s (coverage %+v, results %+v), want %s", got, coverage, analysis.Results, tc.want)
			}
		})
	}
}
