package main

import (
	"io"
	"strings"
	"testing"
)

func TestParseOptions(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		wantErr string
		tenants int
	}{
		{args: []string{"-actor", "ops"}},
		{args: []string{"-dry-run"}},
		{args: []string{"-actor", "ops", "-tenants", "a, b,a,"}, tenants: 2},
		{args: []string{"-actor", "ops", "-tenants", "a", "-resume-after", "analysis-9"}, tenants: 1},
		{args: []string{}, wantErr: "-actor is required"},
		{args: []string{"-actor", "ops", "-resume-after", "x"}, wantErr: "exactly one tenant"},
		{args: []string{"-actor", "ops", "-tenants", "a,b", "-resume-after", "x"}, wantErr: "exactly one tenant"},
		{args: []string{"-actor", "ops", "-batch-size", "0"}, wantErr: "-batch-size"},
		{args: []string{"-actor", "ops", "-batch-size", "1001"}, wantErr: "-batch-size"},
		{args: []string{"-actor", "ops", "-timeout", "0s"}, wantErr: "-timeout"},
		{args: []string{"-actor", "ops", "-concurrency", "0"}, wantErr: "-concurrency"},
		{args: []string{"-actor", "ops", "-concurrency", "65"}, wantErr: "-concurrency"},
		{args: []string{"-actor", "ops", "extra"}, wantErr: "unexpected arguments"},
	} {
		opts, err := parseOptions(tc.args, io.Discard)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("%v: err=%v, want %q", tc.args, err, tc.wantErr)
			}
			continue
		}
		if err != nil || len(opts.tenants) != tc.tenants {
			t.Fatalf("%v: opts=%+v err=%v", tc.args, opts, err)
		}
	}
}
