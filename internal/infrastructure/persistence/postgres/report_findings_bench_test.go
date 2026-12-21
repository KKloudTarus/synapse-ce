package postgres

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	render "github.com/KKloudTarus/synapse-ce/internal/infrastructure/report"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/report"
)

// reportQueryCounter counts statements executed through one pool, including the
// BEGIN/set_config/COMMIT wrappers each repository call uses.
type reportQueryCounter struct {
	mu   sync.Mutex
	n    int64
	prev pgx.QueryTracer
}

func (c *reportQueryCounter) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	if c.prev != nil {
		return c.prev.TraceQueryStart(ctx, conn, data)
	}
	return ctx
}

func (c *reportQueryCounter) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	if c.prev != nil {
		c.prev.TraceQueryEnd(ctx, conn, data)
	}
}

func (c *reportQueryCounter) reset() {
	c.mu.Lock()
	c.n = 0
	c.mu.Unlock()
}

func (c *reportQueryCounter) count() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func reportBenchModePool(t *testing.T, base *pgxpool.Pool, mode string) (*pgxpool.Pool, *reportQueryCounter) {
	t.Helper()
	cfg := base.Config().Copy()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	cfg.ConnConfig.RuntimeParams["plan_cache_mode"] = mode
	counter := &reportQueryCounter{prev: cfg.ConnConfig.Tracer}
	cfg.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("mode pool %s: %v", mode, err)
	}
	t.Cleanup(pool.Close)
	var got string
	if err := pool.QueryRow(context.Background(), "SHOW plan_cache_mode").Scan(&got); err != nil {
		t.Fatalf("read plan_cache_mode: %v", err)
	}
	if got != mode {
		t.Fatalf("plan_cache_mode = %q, want %q", got, mode)
	}
	return pool, counter
}

// reportBenchStartupRead times one first read on a brand-new single-connection pool
// that has run nothing else, so the figure is pure connection + parse + plan startup.
func reportBenchStartupRead(t *testing.T, ctx context.Context, base *pgxpool.Pool, mode string, read func(*FindingRepository) ([]finding.Finding, error)) float64 {
	t.Helper()
	startupPool, _ := reportBenchModePool(t, base, mode)
	start := time.Now()
	if _, err := read(NewFindingRepository(startupPool)); err != nil {
		t.Fatalf("startup read: %v", err)
	}
	return reportBenchMS(time.Since(start))
}

func reportBenchRows(n int) []reportFindingFixture {
	severities := []shared.Severity{shared.SeverityCritical, shared.SeverityHigh, shared.SeverityMedium, shared.SeverityLow, shared.SeverityInfo}
	statuses := []finding.Status{finding.StatusOpen, finding.StatusConfirmed, finding.StatusRemediated, finding.StatusFalsePos}
	rows := make([]reportFindingFixture, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, reportFindingFixture{
			id:             shared.ID(fmt.Sprintf("bench-%d-%05d", n, i)),
			title:          fmt.Sprintf("Scheduled export finding %05d", i),
			kind:           finding.KindManual,
			status:         statuses[i%len(statuses)],
			severity:       severities[i%len(severities)],
			priority:       1 + i%4,
			kev:            i%5 == 0,
			riskScore:      float64((i*7)%100) / 10,
			evidenceScore:  90,
			dedup:          fmt.Sprintf("bench-dedup-%05d", i),
			sources:        []string{"grype", "osv", "nvd"},
			directBumps:    []string{"left-pad", "right-pad"},
			publicExploit:  i%3 == 0,
			epssPercentile: float64(i%100) / 100,
			class:          finding.ClassThirdParty,
		})
	}
	return rows
}

func reportBenchMedian(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}

func reportBenchSpread(values []float64) (min, max float64) {
	if len(values) == 0 {
		return 0, 0
	}
	min, max = values[0], values[0]
	for _, v := range values[1:] {
		if v < min {
			min = v
		}
		if v > max {
			max = v
		}
	}
	return min, max
}

func reportBenchMS(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func engagementForBench(eid shared.ID, at time.Time) (*engagement.Engagement, error) {
	return engagement.New(eid, "bench", "bench-engagement", "Bench Client", at)
}

// reportBenchDataRowBytes counts the DataRow wire bytes (message header, field count,
// per-field length prefix and payload) the client receives for one query.
func reportBenchDataRowBytes(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, eid shared.ID) int64 {
	t.Helper()
	var total int64
	err := WithContextTenant(ctx, pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, eid.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			values := rows.RawValues()
			total += 5 + 2
			for _, v := range values {
				total += 4
				if v != nil {
					total += int64(len(v))
				}
			}
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatalf("measure DataRow bytes: %v", err)
	}
	return total
}

// reportBenchExplain prepares the SELECT under the tenant (plan mode comes from the
// pool's connection setting) and runs EXPLAIN (ANALYZE, BUFFERS) EXECUTE, so generic
// plans must retain $1 and custom plans show the literal ID. name must be unique per
// prepared statement on the connection; it is deallocated before returning.
func reportBenchExplain(t *testing.T, ctx context.Context, pool *pgxpool.Pool, name, query string, eid shared.ID, label string) {
	t.Helper()
	err := WithContextTenant(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "PREPARE "+name+"(text) AS "+query); err != nil {
			return err
		}
		defer func() {
			_, _ = tx.Exec(ctx, "DEALLOCATE "+name)
		}()
		// EXECUTE takes literal values, not protocol parameters; inline the ID
		// quoted, exactly as scan_job_repo_test.go does.
		rows, err := tx.Query(ctx, fmt.Sprintf("EXPLAIN (ANALYZE, BUFFERS) EXECUTE %s('%s')", name, eid.String()))
		if err != nil {
			return err
		}
		defer rows.Close()
		var plan []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				return err
			}
			plan = append(plan, line)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		joined := strings.Join(plan, "\n")
		t.Logf("BENCH EXPLAIN %s plan=\n%s", label, joined)
		want := "$1"
		if pool.Config().ConnConfig.RuntimeParams["plan_cache_mode"] == "force_custom_plan" {
			want = eid.String()
		}
		if !strings.Contains(joined, want) {
			return fmt.Errorf("EXPLAIN %s: plan mode %q wants %q in the plan, got:\n%s",
				label, pool.Config().ConnConfig.RuntimeParams["plan_cache_mode"], want, joined)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("EXPLAIN %s: %v", label, err)
	}
}

// TestReportFindingPairedMeasurement is opt-in: set SYNAPSE_REPORT_BENCH=1. It runs
// identical 500 and 1,001 row datasets through both reads, verifies parity first,
// then records cold reads separately from two warmups and ten alternating AB/BA
// pairs per plan mode, plus EXPLAIN (ANALYZE, BUFFERS), DataRow bytes, SQL counts and
// complete PDF/HTML/DOCX export latency. It asserts no timing, so CI never flakes.
func TestReportFindingPairedMeasurement(t *testing.T) {
	if os.Getenv("SYNAPSE_REPORT_BENCH") != "1" {
		t.Skip("set SYNAPSE_REPORT_BENCH=1 to run the paired report-read measurement")
	}
	pool, _ := ownershipTestDatabase(t, 0, nil)
	seedReportTenant(t, pool, "bench")
	ectx := shared.WithTenant(context.Background(), "bench")
	at := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	engRepo := NewEngagementRepository(pool)

	var serverVersion, sharedBuffers, workMem string
	if err := pool.QueryRow(ectx, "SELECT version()").Scan(&serverVersion); err != nil {
		t.Fatalf("server version: %v", err)
	}
	_ = pool.QueryRow(ectx, "SHOW shared_buffers").Scan(&sharedBuffers)
	_ = pool.QueryRow(ectx, "SHOW work_mem").Scan(&workMem)
	t.Logf("BENCH ENV postgres=%q go=%s arch=%s gomaxprocs=%d shared_buffers=%q work_mem=%q",
		serverVersion, runtime.Version(), runtime.GOARCH, runtime.GOMAXPROCS(0), sharedBuffers, workMem)

	insight := ports.ReportInsight{
		DetectionSources: []string{"grype", "osv"}, HasScan: true, ScanTime: at,
		EvidenceIntact: true, EvidenceHead: "abababababababababababababababababababababababababababababababab",
		EvidenceCount: 3, ThirdPartyFindings: 500, RawFindings: 500, Actionable: 500,
	}

	for _, size := range []int{500, 1001} {
		eid := shared.ID(fmt.Sprintf("bench-%d-%s", size, randHex(t)))
		eng, err := engagementForBench(eid, at)
		if err != nil {
			t.Fatalf("engagement: %v", err)
		}
		if err := engRepo.Create(ectx, eng); err != nil {
			t.Fatalf("create bench engagement: %v", err)
		}
		cleanupReportFixture(t, pool, "bench", eid)
		rows := reportBenchRows(size)
		seedReportFindings(t, ectx, pool, NewFindingRepository(pool), "bench", eid, rows)

		for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
			fullQuery := `SELECT ` + findingCols + findingListSource
			narrowQuery := `SELECT ` + findingReportCols + findingListSource

			// Cold first read per path, each on its own fresh single-connection pool
			// before any other query runs there: this is connection + parse + plan
			// startup, kept out of the warm pairs below. Excluded from medians.
			coldFull := reportBenchStartupRead(t, ectx, pool, mode, func(r *FindingRepository) ([]finding.Finding, error) {
				return r.ListPublishableByEngagement(ectx, eid)
			})
			coldNarrow := reportBenchStartupRead(t, ectx, pool, mode, func(r *FindingRepository) ([]finding.Finding, error) {
				return r.ListPublishableForReport(ectx, eid)
			})
			t.Logf("BENCH STARTUP size=%d mode=%s full_ms=%.3f narrow_ms=%.3f (first read on a fresh connection)", size, mode, coldFull, coldNarrow)

			modePool, counter := reportBenchModePool(t, pool, mode)
			modeRepo := NewFindingRepository(modePool)

			// Parity must hold on this exact dataset before any timing.
			full, err := modeRepo.ListPublishableByEngagement(ectx, eid)
			if err != nil {
				t.Fatalf("full read: %v", err)
			}
			narrow, err := modeRepo.ListPublishableForReport(ectx, eid)
			if err != nil {
				t.Fatalf("narrow read: %v", err)
			}
			if len(full) != size || len(narrow) != size {
				t.Fatalf("size %d: full=%d narrow=%d publishable rows, want %d", size, len(full), len(narrow), size)
			}
			if !slices.Equal(reportFindingIDs(full), reportFindingIDs(narrow)) {
				t.Fatalf("size %d mode %s: ordered IDs differ", size, mode)
			}
			for i := range full {
				if !sameReportFinding(full[i], narrow[i]) {
					t.Fatalf("size %d mode %s: finding %s differs", size, mode, full[i].ID)
				}
			}

			fullBytes := reportBenchDataRowBytes(t, ectx, modePool, fullQuery, eid)
			narrowBytes := reportBenchDataRowBytes(t, ectx, modePool, narrowQuery, eid)
			t.Logf("BENCH BYTES size=%d mode=%s full_datarow=%d narrow_datarow=%d reduction=%d",
				size, mode, fullBytes, narrowBytes, fullBytes-narrowBytes)

			// One parity export per format on the big dataset before timing. All repos
			// use the mode pool so SQL counts cover the whole export.
			modeEngRepo := NewEngagementRepository(modePool)
			modeRetestRepo := NewRetestRepository(modePool)
			narrowSvc := report.NewService(modeEngRepo, modeRepo, modeRetestRepo, nil, render.NewRenderer(),
				fixedReportInsight{ins: insight}, reportTestClock{now: at}, "v9.9.9")
			narrowSvc.RegisterFormat(report.FormatHTML, render.NewHTMLRenderer())
			narrowSvc.RegisterFormat(report.FormatDOCX, render.NewDOCXRenderer())
			fullSvc := report.NewService(modeEngRepo, reportFullOnlyFindings{modeRepo}, modeRetestRepo, nil, render.NewRenderer(),
				fixedReportInsight{ins: insight}, reportTestClock{now: at}, "v9.9.9")
			fullSvc.RegisterFormat(report.FormatHTML, render.NewHTMLRenderer())
			fullSvc.RegisterFormat(report.FormatDOCX, render.NewDOCXRenderer())
			export := func(svc *report.Service, format string) ([]byte, error) {
				switch format {
				case "pdf":
					data, _, err := svc.Generate(ectx, "bench", eid)
					return data, err
				case report.FormatHTML:
					data, _, _, err := svc.Render(ectx, "bench", eid, report.Options{Format: report.FormatHTML, Type: report.TypeRetest})
					return data, err
				default:
					data, _, _, err := svc.Render(ectx, "bench", eid, report.Options{Format: report.FormatDOCX, Type: report.TypeRetest})
					return data, err
				}
			}
			for _, format := range []string{"pdf", report.FormatHTML, report.FormatDOCX} {
				nBytes, err := export(narrowSvc, format)
				if err != nil {
					t.Fatalf("narrow parity export %s: %v", format, err)
				}
				fBytes, err := export(fullSvc, format)
				if err != nil {
					t.Fatalf("full parity export %s: %v", format, err)
				}
				if len(nBytes) == 0 {
					t.Fatalf("size %d mode %s: %s narrow export produced no bytes", size, mode, format)
				}
				if !bytes.Equal(nBytes, fBytes) {
					t.Fatalf("size %d mode %s: %s export bytes differ (narrow=%d full=%d)", size, mode, format, len(nBytes), len(fBytes))
				}
				t.Logf("BENCH EXPORT BYTES size=%d mode=%s format=%s bytes=%d", size, mode, format, len(nBytes))
			}

			read := func(fn func() ([]finding.Finding, error)) (float64, int64) {
				counter.reset()
				start := time.Now()
				if _, err := fn(); err != nil {
					t.Fatalf("timed read: %v", err)
				}
				return reportBenchMS(time.Since(start)), counter.count()
			}
			for i := 0; i < 2; i++ {
				read(func() ([]finding.Finding, error) { return modeRepo.ListPublishableByEngagement(ectx, eid) })
				read(func() ([]finding.Finding, error) { return modeRepo.ListPublishableForReport(ectx, eid) })
			}
			var fullMS, narrowMS, reductions []float64
			var fullSQL, narrowSQL int64
			for i := 0; i < 10; i++ {
				var dFull, dNarrow float64
				var nFull, nNarrow int64
				if i%2 == 0 {
					dFull, nFull = read(func() ([]finding.Finding, error) { return modeRepo.ListPublishableByEngagement(ectx, eid) })
					dNarrow, nNarrow = read(func() ([]finding.Finding, error) { return modeRepo.ListPublishableForReport(ectx, eid) })
				} else {
					dNarrow, nNarrow = read(func() ([]finding.Finding, error) { return modeRepo.ListPublishableForReport(ectx, eid) })
					dFull, nFull = read(func() ([]finding.Finding, error) { return modeRepo.ListPublishableByEngagement(ectx, eid) })
				}
				fullMS = append(fullMS, dFull)
				narrowMS = append(narrowMS, dNarrow)
				reductions = append(reductions, dFull-dNarrow)
				fullSQL, narrowSQL = nFull, nNarrow
				order := "AB"
				if i%2 == 1 {
					order = "BA"
				}
				t.Logf("BENCH READ PAIR size=%d mode=%s pair=%d order=%s full_ms=%.3f narrow_ms=%.3f full_sql=%d narrow_sql=%d",
					size, mode, i, order, dFull, dNarrow, nFull, nNarrow)
			}
			fullMin, fullMax := reportBenchSpread(fullMS)
			narrowMin, narrowMax := reportBenchSpread(narrowMS)
			t.Logf("BENCH READ SUMMARY size=%d mode=%s full_median_ms=%.3f narrow_median_ms=%.3f paired_reduction_median_ms=%.3f full_min_ms=%.3f full_max_ms=%.3f narrow_min_ms=%.3f narrow_max_ms=%.3f full_sql=%d narrow_sql=%d",
				size, mode, reportBenchMedian(fullMS), reportBenchMedian(narrowMS), reportBenchMedian(reductions),
				fullMin, fullMax, narrowMin, narrowMax, fullSQL, narrowSQL)

			reportBenchExplain(t, ectx, modePool, "report_bench_full_"+fmt.Sprint(size)+"_"+mode, fullQuery, eid,
				fmt.Sprintf("size=%d mode=%s path=full", size, mode))
			reportBenchExplain(t, ectx, modePool, "report_bench_narrow_"+fmt.Sprint(size)+"_"+mode, narrowQuery, eid,
				fmt.Sprintf("size=%d mode=%s path=narrow", size, mode))

			// Complete export latency by format, same AB/BA schedule.
			for _, format := range []string{"pdf", report.FormatHTML, report.FormatDOCX} {
				timeExport := func(svc *report.Service) (float64, int64) {
					counter.reset()
					start := time.Now()
					if _, err := export(svc, format); err != nil {
						t.Fatalf("timed %s export: %v", format, err)
					}
					return reportBenchMS(time.Since(start)), counter.count()
				}
				for i := 0; i < 2; i++ {
					timeExport(fullSvc)
					timeExport(narrowSvc)
				}
				var fullExport, narrowExport, exportReductions []float64
				var fullSQL, narrowSQL int64
				for i := 0; i < 10; i++ {
					var dFull, dNarrow float64
					var nFull, nNarrow int64
					if i%2 == 0 {
						dFull, nFull = timeExport(fullSvc)
						dNarrow, nNarrow = timeExport(narrowSvc)
					} else {
						dNarrow, nNarrow = timeExport(narrowSvc)
						dFull, nFull = timeExport(fullSvc)
					}
					fullExport = append(fullExport, dFull)
					narrowExport = append(narrowExport, dNarrow)
					exportReductions = append(exportReductions, dFull-dNarrow)
					fullSQL, narrowSQL = nFull, nNarrow
					order := "AB"
					if i%2 == 1 {
						order = "BA"
					}
					t.Logf("BENCH EXPORT PAIR size=%d mode=%s format=%s pair=%d order=%s full_ms=%.3f narrow_ms=%.3f full_sql=%d narrow_sql=%d",
						size, mode, format, i, order, dFull, dNarrow, nFull, nNarrow)
				}
				fullMin, fullMax := reportBenchSpread(fullExport)
				narrowMin, narrowMax := reportBenchSpread(narrowExport)
				t.Logf("BENCH EXPORT SUMMARY size=%d mode=%s format=%s full_median_ms=%.3f narrow_median_ms=%.3f paired_reduction_median_ms=%.3f full_min_ms=%.3f full_max_ms=%.3f narrow_min_ms=%.3f narrow_max_ms=%.3f full_sql=%d narrow_sql=%d",
					size, mode, format, reportBenchMedian(fullExport), reportBenchMedian(narrowExport), reportBenchMedian(exportReductions),
					fullMin, fullMax, narrowMin, narrowMax, fullSQL, narrowSQL)
			}
		}
	}
}
