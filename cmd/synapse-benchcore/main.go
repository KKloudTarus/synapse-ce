// Command synapse-benchcore runs the engine-neutral benchmark core (#1640): it runs the scorer's control
// suites, converts the legacy SCA benchmark into neutral truth and observations, issues run-start
// receipts, binds scorecards, evaluates closure and builds the publication bundle. It executes no
// scanner.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore/scabridge"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/scabench"
)

// Exit codes.
const (
	exitOK        = 0
	exitError     = 1
	exitUsage     = 2
	exitNotClosed = 3
	// exitIncomplete is compare's exit when a requested participant is missing, rejected or invalid, or
	// the participants are not comparable. The comparison document is still written.
	exitIncomplete = 3
	// exitBlocked is closure's and publish's exit when the manifest does not close. The closure report,
	// or the bundle, is still written.
	exitBlocked = 3
)

const usage = `usage: synapse-benchcore <command> [flags]

commands:
  controls            run the manifest's control suites and print their results (score runs them too)
  truth-from-scabench convert the legacy SCA oracle into a neutral truth set
  observe-scabench    convert one engine's legacy SCA observations into neutral observations
  receipt             issue a run-start receipt for a profile
  score               score one engine's observations and bind the scorecard
  scorecard           build one engine's standalone report from its inputs (json or markdown)
  schedule            print the run schedule a profile's operational protocol preregisters
  measure             build a measurement set from an operator's run measurement files; runs nothing
  compare             compare standalone reports: multi-engine or regression; exit 3 when incomplete
  verify              recompute a scorecard from its inputs; exit 1 unless it matches
  status              report closure status from scorecards; exit 3 while not closed
  closure             evaluate closure from an artefact directory (json or markdown); exit 3 when blocked
  publish             build the publication bundle from an artefact directory; exit 3 when blocked
  digest              print the digest of a manifest, truth set, observations or receipt
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return exitUsage
	}
	commands := map[string]func([]string, io.Writer) (int, error){
		"controls":            cmdControls,
		"truth-from-scabench": cmdTruthFromSCABench,
		"observe-scabench":    cmdObserveSCABench,
		"receipt":             cmdReceipt,
		"score":               cmdScore,
		"scorecard":           cmdScorecard,
		"schedule":            cmdSchedule,
		"measure":             cmdMeasure,
		"compare":             cmdCompare,
		"verify":              cmdVerify,
		"status":              cmdStatus,
		"closure":             cmdClosure,
		"publish":             cmdPublish,
		"digest":              cmdDigest,
	}
	command, ok := commands[args[0]]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n%s", args[0], usage)
		return exitUsage
	}
	code, err := command(args[1:], stdout)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "synapse-benchcore %s: %v\n", args[0], err)
		var usageErr usageError
		if errors.As(err, &usageErr) {
			return exitUsage
		}
		return exitError
	}
	return code
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// optionalFlags are the flags a command accepts beyond its required ones.
var optionalFlags = map[string][]string{
	"receipt":   {"source-tree", "recorded-at"},
	"scorecard": {"format", "measurements"},
	"compare":   {"engines", "baseline", "candidate", "format"},
	"closure":   {"format"},
	"publish":   {"out", "tar"},
}

// parse accepts exactly the command's required and optional flags, so a command refuses a flag it does
// not use: observe-scabench cannot be handed an oracle.
func parse(name string, args []string, required ...string) (*flag.FlagSet, map[string]*string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	values := map[string]*string{}
	for _, f := range append(append([]string{}, required...), optionalFlags[name]...) {
		values[f] = fs.String(f, "", f)
	}
	if err := fs.Parse(args); err != nil {
		return nil, nil, usageError{err.Error()}
	}
	var missing []string
	for _, r := range required {
		if strings.TrimSpace(*values[r]) == "" {
			missing = append(missing, "-"+r)
		}
	}
	if len(missing) > 0 {
		return nil, nil, usageError{"missing " + strings.Join(missing, ", ")}
	}
	return fs, values, nil
}

func open[T any](path string, decode func(io.Reader) (T, error)) (T, error) {
	var zero T
	f, err := os.Open(path) // #nosec G304 -- operator-supplied benchmark input
	if err != nil {
		return zero, err
	}
	defer func() { _ = f.Close() }()
	v, err := decode(f)
	if err != nil {
		return zero, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

func write(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func cmdControls(args []string, out io.Writer) (int, error) {
	_, v, err := parse("controls", args, "manifest")
	if err != nil {
		return 0, err
	}
	m, err := open(*v["manifest"], benchcore.DecodeManifest)
	if err != nil {
		return 0, err
	}
	results, _, err := benchcore.RunControlSuites(m)
	if err != nil {
		return 0, err
	}
	return exitOK, write(out, results)
}

func cmdTruthFromSCABench(args []string, out io.Writer) (int, error) {
	_, v, err := parse("truth-from-scabench", args, "oracle", "catalog", "profile", "version")
	if err != nil {
		return 0, err
	}
	oracle, err := open(*v["oracle"], scabench.DecodeOracle)
	if err != nil {
		return 0, err
	}
	catalog, err := open(*v["catalog"], scabench.DecodeCatalog)
	if err != nil {
		return 0, err
	}
	truth, err := scabridge.Truth(*v["profile"], *v["version"], catalog, oracle)
	if err != nil {
		return 0, err
	}
	return exitOK, write(out, truth.Canonical())
}

// cmdObserveSCABench converts one engine's observations. Its capabilities come from the manifest's frozen
// enrollment; it reads no oracle.
func cmdObserveSCABench(args []string, out io.Writer) (int, error) {
	_, v, err := parse("observe-scabench", args, "observations", "manifest", "profile", "engine")
	if err != nil {
		return 0, err
	}
	m, err := open(*v["manifest"], benchcore.DecodeManifest)
	if err != nil {
		return 0, err
	}
	profile, ok := m.Profile(*v["profile"])
	if !ok {
		return 0, fmt.Errorf("profile %q is not in the manifest", *v["profile"])
	}
	var capabilities []string
	enrolled := false
	for _, e := range profile.RequiredEnrollment {
		if e.EngineID == *v["engine"] {
			capabilities, enrolled = e.DeclaredCapabilities, true
		}
	}
	if !enrolled {
		return 0, fmt.Errorf("engine %q is not enrolled in profile %s", *v["engine"], profile.ID)
	}
	set, err := open(*v["observations"], scabench.DecodeObservationSet)
	if err != nil {
		return 0, err
	}
	if set.CatalogDigest != profile.Corpus.Digest {
		return 0, fmt.Errorf("observation set is of catalog %s; profile %s froze %s", set.CatalogDigest, profile.ID, profile.Corpus.Digest)
	}
	neutral := []benchcore.Observation{}
	for _, o := range set.Observations {
		if string(o.Engine) != *v["engine"] {
			continue
		}
		n, err := scabridge.Observation(profile.ID, o, capabilities)
		if err != nil {
			return 0, err
		}
		neutral = append(neutral, n.Canonical())
	}
	return exitOK, write(out, neutral)
}

func cmdReceipt(args []string, out io.Writer) (int, error) {
	_, v, err := parse("receipt", args, "manifest", "profile", "run-key", "commit", "runner")
	if err != nil {
		return 0, err
	}
	m, err := open(*v["manifest"], benchcore.DecodeManifest)
	if err != nil {
		return 0, err
	}
	receipt, err := benchcore.NewRunStartReceipt(m, benchcore.RunStart{
		ProfileID: *v["profile"], RunKey: *v["run-key"], ImplementationCommit: *v["commit"],
		SourceTreeDigest: *v["source-tree"], RunnerIdentity: *v["runner"], RecordedAt: *v["recorded-at"],
	})
	if err != nil {
		return 0, err
	}
	return exitOK, write(out, receipt)
}

// bindInputs reads the manifest, receipt, truth and observations a scorecard is bound from.
func bindInputs(v map[string]*string) (benchcore.ClosureManifest, benchcore.RunStartReceipt, benchcore.Binding, error) {
	m, err := open(*v["manifest"], benchcore.DecodeManifest)
	if err != nil {
		return benchcore.ClosureManifest{}, benchcore.RunStartReceipt{}, benchcore.Binding{}, err
	}
	receipt, err := open(*v["receipt"], benchcore.DecodeReceipt)
	if err != nil {
		return benchcore.ClosureManifest{}, benchcore.RunStartReceipt{}, benchcore.Binding{}, err
	}
	truth, err := open(*v["truth"], benchcore.DecodeTruth)
	if err != nil {
		return benchcore.ClosureManifest{}, benchcore.RunStartReceipt{}, benchcore.Binding{}, err
	}
	observations, err := open(*v["observations"], benchcore.DecodeObservations)
	if err != nil {
		return benchcore.ClosureManifest{}, benchcore.RunStartReceipt{}, benchcore.Binding{}, err
	}
	if len(observations) == 0 {
		return benchcore.ClosureManifest{}, benchcore.RunStartReceipt{}, benchcore.Binding{}, errors.New("no observations: an engine that ran nothing has no scorecard to bind")
	}
	return m, receipt, benchcore.Binding{Engine: observations[0].Engine, Truth: truth, Observations: observations}, nil
}

func bind(v map[string]*string) (benchcore.Scorecard, error) {
	m, receipt, b, err := bindInputs(v)
	if err != nil {
		return benchcore.Scorecard{}, err
	}
	return benchcore.BindScorecard(m, receipt, b)
}

// cmdScorecard builds the standalone report from the same inputs as score. It never takes a scorecard,
// so every number it prints was computed by the core here, and it reads no other engine's output.
func cmdScorecard(args []string, out io.Writer) (int, error) {
	_, v, err := parse("scorecard", args, "manifest", "receipt", "truth", "observations")
	if err != nil {
		return 0, err
	}
	format, err := outputFormat(v["format"])
	if err != nil {
		return 0, err
	}
	m, receipt, b, err := bindInputs(v)
	if err != nil {
		return 0, err
	}
	if path := *v["measurements"]; path != "" {
		set, err := open(path, benchcore.DecodeMeasurementSet)
		if err != nil {
			return 0, err
		}
		b.Measurements = &set
	}
	report, err := benchcore.BuildReport(m, receipt, b)
	if err != nil {
		return 0, err
	}
	if format == formatMarkdown {
		return exitOK, renderReport(out, report)
	}
	return exitOK, write(out, report)
}

type scheduleReport struct {
	ProfileID      string                   `json:"profile_id"`
	ProtocolDigest string                   `json:"protocol_digest"`
	Runs           []benchcore.ScheduledRun `json:"runs"`
}

// cmdSchedule prints the runs a profile's operational protocol preregisters, in execution order, so an
// operator's runner can follow it. It runs nothing.
func cmdSchedule(args []string, out io.Writer) (int, error) {
	_, v, err := parse("schedule", args, "manifest", "profile")
	if err != nil {
		return 0, err
	}
	m, err := open(*v["manifest"], benchcore.DecodeManifest)
	if err != nil {
		return 0, err
	}
	profile, ok := m.Profile(*v["profile"])
	if !ok {
		return 0, fmt.Errorf("profile %q is not in the manifest", *v["profile"])
	}
	if profile.Operational == nil {
		return 0, fmt.Errorf("profile %s publishes no operational protocol", profile.ID)
	}
	digest, err := benchcore.DigestProtocol(*profile.Operational)
	if err != nil {
		return 0, err
	}
	return exitOK, write(out, scheduleReport{ProfileID: profile.ID, ProtocolDigest: digest, Runs: profile.Operational.Schedule()})
}

// cmdMeasure ingests the run measurement files an operator's runner wrote, one per scheduled run, and
// writes the measurement set. It executes nothing. It fails closed: a scheduled run, repetition or asset
// that is missing, or any run that does not match the protocol and the receipt, is an error and no set
// is written.
func cmdMeasure(args []string, out io.Writer) (int, error) {
	fs, v, err := parse("measure", args, "manifest", "receipt")
	if err != nil {
		return 0, err
	}
	m, err := open(*v["manifest"], benchcore.DecodeManifest)
	if err != nil {
		return 0, err
	}
	receipt, err := open(*v["receipt"], benchcore.DecodeReceipt)
	if err != nil {
		return 0, err
	}
	if fs.NArg() == 0 {
		return 0, usageError{"measure takes the run measurement files after its flags"}
	}
	var runs []benchcore.RunMeasurement
	for _, path := range fs.Args() {
		r, err := open(path, benchcore.DecodeRunMeasurement)
		if err != nil {
			return 0, err
		}
		runs = append(runs, r)
	}
	set, err := benchcore.NewMeasurementSet(m, receipt, runs)
	if err != nil {
		return 0, err
	}
	return exitOK, write(out, set)
}

// cmdCompare compares standalone reports. In multi-engine mode -engines lists the requested engines and
// the reports follow the flags; in regression mode -baseline and -candidate name one report each. -truth
// is the profile's frozen truth set, which every report is held to. A requested participant without a
// report is listed as missing and the comparison is incomplete. A malformed request is a usage error.
func cmdCompare(args []string, out io.Writer) (int, error) {
	fs, v, err := parse("compare", args, "manifest", "profile", "mode", "truth")
	if err != nil {
		return 0, err
	}
	format, err := outputFormat(v["format"])
	if err != nil {
		return 0, err
	}
	m, err := open(*v["manifest"], benchcore.DecodeManifest)
	if err != nil {
		return 0, err
	}
	truth, err := open(*v["truth"], benchcore.DecodeTruth)
	if err != nil {
		return 0, err
	}
	req := benchcore.ComparisonRequest{Mode: *v["mode"], ProfileID: *v["profile"], Truth: truth}
	switch req.Mode {
	case benchcore.ModeMultiEngine:
		if *v["baseline"] != "" || *v["candidate"] != "" {
			return 0, usageError{"multi-engine takes -engines and report paths, not -baseline or -candidate"}
		}
		for _, e := range strings.Split(*v["engines"], ",") {
			if e = strings.TrimSpace(e); e != "" {
				req.Engines = append(req.Engines, e)
			}
		}
		for _, path := range fs.Args() {
			r, err := open(path, benchcore.DecodeReport)
			if err != nil {
				return 0, err
			}
			req.Reports = append(req.Reports, r)
		}
	case benchcore.ModeRegression:
		if *v["engines"] != "" || fs.NArg() > 0 {
			return 0, usageError{"regression takes -baseline and -candidate, not -engines or report paths"}
		}
		for flagName, target := range map[string]**benchcore.Report{"baseline": &req.Baseline, "candidate": &req.Candidate} {
			if *v[flagName] == "" {
				continue // a missing participant is a result, recorded by Compare
			}
			r, err := open(*v[flagName], benchcore.DecodeReport)
			if err != nil {
				return 0, err
			}
			*target = &r
		}
	default:
		return 0, usageError{"-mode must be " + benchcore.ModeMultiEngine + " or " + benchcore.ModeRegression}
	}
	comparison, err := benchcore.Compare(m, req)
	if errors.Is(err, benchcore.ErrInvalidComparison) {
		return 0, usageError{err.Error()}
	}
	if err != nil {
		return 0, err
	}
	if format == formatMarkdown {
		err = renderComparison(out, comparison)
	} else {
		err = write(out, comparison)
	}
	if err != nil {
		return 0, err
	}
	if comparison.Status != benchcore.ComparisonComplete {
		return exitIncomplete, nil
	}
	return exitOK, nil
}

func cmdScore(args []string, out io.Writer) (int, error) {
	_, v, err := parse("score", args, "manifest", "receipt", "truth", "observations")
	if err != nil {
		return 0, err
	}
	card, err := bind(v)
	if err != nil {
		return 0, err
	}
	return exitOK, write(out, card)
}

// cmdVerify recomputes a scorecard from the inputs it names and requires the same id. status only checks
// that a card is consistent with the manifest; verify proves the core computed it from these inputs.
func cmdVerify(args []string, out io.Writer) (int, error) {
	_, v, err := parse("verify", args, "manifest", "receipt", "truth", "observations", "card")
	if err != nil {
		return 0, err
	}
	claimed, err := open(*v["card"], benchcore.DecodeScorecard)
	if err != nil {
		return 0, err
	}
	recomputed, err := bind(v)
	if err != nil {
		return 0, err
	}
	if recomputed.ID != claimed.ID {
		return 0, fmt.Errorf("scorecard %s does not match the %s recomputed from its inputs", claimed.ID, recomputed.ID)
	}
	_, err = fmt.Fprintln(out, "verified", claimed.ID)
	return exitOK, err
}

type statusReport struct {
	Manifest string            `json:"manifest"`
	Revision int               `json:"revision"`
	Profiles map[string]string `json:"profiles"`
	Closed   bool              `json:"closed"`
}

func cmdStatus(args []string, out io.Writer) (int, error) {
	fs, v, err := parse("status", args, "manifest")
	if err != nil {
		return 0, err
	}
	m, err := open(*v["manifest"], benchcore.DecodeManifest)
	if err != nil {
		return 0, err
	}
	var cards []benchcore.Scorecard
	for _, path := range fs.Args() {
		card, err := open(path, benchcore.DecodeScorecard)
		if err != nil {
			return 0, err
		}
		cards = append(cards, card)
	}
	status := benchcore.ClosureStatus(m, cards)
	report := statusReport{Manifest: m.ManifestID, Revision: m.Revision, Profiles: status, Closed: benchcore.Closed(status)}
	if err := write(out, report); err != nil {
		return 0, err
	}
	if !report.Closed {
		return exitNotClosed, nil
	}
	return exitOK, nil
}

func cmdDigest(args []string, out io.Writer) (int, error) {
	_, v, err := parse("digest", args, "kind", "file")
	if err != nil {
		return 0, err
	}
	var digest string
	switch *v["kind"] {
	case "manifest":
		m, err := open(*v["file"], benchcore.DecodeManifest)
		if err != nil {
			return 0, err
		}
		digest, err = benchcore.DigestManifest(m)
		if err != nil {
			return 0, err
		}
	case "truth":
		t, err := open(*v["file"], benchcore.DecodeTruth)
		if err != nil {
			return 0, err
		}
		digest, err = benchcore.DigestTruth(t)
		if err != nil {
			return 0, err
		}
	case "observations":
		o, err := open(*v["file"], benchcore.DecodeObservations)
		if err != nil {
			return 0, err
		}
		digest, err = benchcore.DigestObservations(o)
		if err != nil {
			return 0, err
		}
	case "receipt":
		r, err := open(*v["file"], benchcore.DecodeReceipt)
		if err != nil {
			return 0, err
		}
		digest, err = benchcore.DigestReceipt(r)
		if err != nil {
			return 0, err
		}
	default:
		return 0, usageError{"-kind must be manifest, truth, observations or receipt"}
	}
	_, err = fmt.Fprintln(out, digest)
	return exitOK, err
}
