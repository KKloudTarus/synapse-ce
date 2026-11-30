package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore/publication"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

// maxArtefacts bounds how many files one artefact directory may hold.
const maxArtefacts = 10000

// maxUSTARTime is the latest modification time a ustar header encodes: eleven octal digits.
const maxUSTARTime = 1<<33 - 1

// readArtefacts reads every regular file under root, with slash-separated paths relative to it. A
// symbolic link or any other non-regular file is refused: an artefact must be the bytes in the
// directory, not something it points to. Each file is read up to one byte past the document limit, so
// an oversized file is refused by the decoder without being read whole.
func readArtefacts(root string) ([]publication.Artefact, error) {
	var out []publication.Artefact
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", p)
		}
		if len(out) >= maxArtefacts {
			return fmt.Errorf("the artefact directory holds more than %d files", maxArtefacts)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		f, err := os.Open(p) // #nosec G304 -- a file inside the operator-supplied artefact directory
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(f, benchmark.MaxJSONBytes+1))
		_ = f.Close()
		if err != nil {
			return err
		}
		out = append(out, publication.Artefact{Path: filepath.ToSlash(rel), Data: data})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read artefacts: %w", err)
	}
	return out, nil
}

// evaluate reads the manifest and the artefact directory and evaluates closure. It executes nothing.
func evaluate(v map[string]*string) (publication.Evaluation, []byte, error) {
	data, err := os.ReadFile(*v["manifest"]) // #nosec G304 -- operator-supplied manifest
	if err != nil {
		return publication.Evaluation{}, nil, err
	}
	m, err := benchcore.DecodeManifest(bytes.NewReader(data))
	if err != nil {
		return publication.Evaluation{}, nil, fmt.Errorf("%s: %w", *v["manifest"], err)
	}
	artefacts, err := readArtefacts(*v["artefacts"])
	if err != nil {
		return publication.Evaluation{}, nil, err
	}
	ev, err := publication.Evaluate(m, artefacts)
	return ev, data, err
}

// cmdClosure evaluates closure of the manifest over an artefact directory and writes the closure report.
// It exits 3 when closure is blocked; the report lists every reason.
func cmdClosure(args []string, out io.Writer) (int, error) {
	_, v, err := parse("closure", args, "manifest", "artefacts")
	if err != nil {
		return 0, err
	}
	format, err := outputFormat(v["format"])
	if err != nil {
		return 0, err
	}
	ev, _, err := evaluate(v)
	if err != nil {
		return 0, err
	}
	if format == formatMarkdown {
		_, err = io.WriteString(out, publication.Summary(ev))
	} else {
		err = write(out, ev.Report)
	}
	if err != nil {
		return 0, err
	}
	return closureExit(ev), nil
}

func closureExit(ev publication.Evaluation) int {
	if ev.Report.Closure != publication.ClosureClosed {
		return exitBlocked
	}
	return exitOK
}

// sourceDateEpoch reads SOURCE_DATE_EPOCH. Unset or empty records nothing; anything else must be a
// non-negative integer number of seconds.
func sourceDateEpoch() (*int64, error) {
	raw, ok := os.LookupEnv("SOURCE_DATE_EPOCH")
	if !ok || raw == "" {
		return nil, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 || v > maxUSTARTime {
		return nil, usageError{"SOURCE_DATE_EPOCH must be an integer number of seconds from 0 to " + strconv.FormatInt(maxUSTARTime, 10)}
	}
	return &v, nil
}

// cmdPublish evaluates closure and writes the publication bundle to a new directory (-out) or a new tar
// file (-tar). It refuses to overwrite either. It exits 3 when closure is blocked; the bundle, which
// says so, is still written.
func cmdPublish(args []string, out io.Writer) (int, error) {
	_, v, err := parse("publish", args, "manifest", "artefacts")
	if err != nil {
		return 0, err
	}
	dir, tarPath := *v["out"], *v["tar"]
	if (dir == "") == (tarPath == "") {
		return 0, usageError{"publish takes exactly one of -out and -tar"}
	}
	epoch, err := sourceDateEpoch()
	if err != nil {
		return 0, err
	}
	ev, manifestData, err := evaluate(v)
	if err != nil {
		return 0, err
	}
	in := publication.BundleInput{ManifestData: manifestData, SourceDateEpoch: epoch}
	bundle, err := publication.BuildBundle(ev, in)
	if err != nil {
		return 0, err
	}
	if tarPath != "" {
		err = writeTar(tarPath, bundle, in)
	} else {
		err = writeBundleDir(dir, bundle)
	}
	if err != nil {
		return 0, err
	}
	if _, err := fmt.Fprintf(out, "%s %s %d files\n", ev.Report.Closure, ev.Report.ID, len(bundle.Files)); err != nil {
		return 0, err
	}
	return closureExit(ev), nil
}

// writeTar encodes the whole archive before it creates the file, so a member the format cannot encode
// leaves no partial file behind.
func writeTar(p string, b publication.Bundle, in publication.BundleInput) error {
	var buf bytes.Buffer
	if err := b.WriteTar(&buf, in.ModTime()); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G304 -- operator-chosen output path
	if err != nil {
		return err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// writeBundleDir writes the bundle into a directory that must not exist yet. Member paths were checked
// to be clean and relative when the bundle was built; each is checked again to stay inside dir.
func writeBundleDir(dir string, b publication.Bundle) error {
	if err := os.Mkdir(dir, 0o755); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists; publish writes a new directory", dir)
		}
		return err
	}
	for _, f := range b.Files {
		target := filepath.Join(dir, filepath.FromSlash(f.Path))
		rel, err := filepath.Rel(dir, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("bundle member %s escapes %s", f.Path, dir)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(target, f.Data, 0o644); err != nil { // #nosec G306 -- a publication is world-readable by design
			return err
		}
	}
	return nil
}
