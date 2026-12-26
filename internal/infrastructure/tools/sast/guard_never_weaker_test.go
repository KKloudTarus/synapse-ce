package sast

import "testing"

// TestGuardEvidenceIsNeverWeaker combines checks, assignments on the sink line and sinks. Each row holds
// the evidence that the wider guard rule, which counted a check on any part of the line, gave for every
// sink and check: g guarded, s sanitized, p propagated, v variable-derived. The checked expression may
// only turn g or s into p, because a mark that the wider rule did not give would hide a finding.
func TestGuardEvidenceIsNeverWeaker(t *testing.T) {
	checks := []string{
		"", "if (!validate(t)) return res.end()", "if (!validate(debug)) return res.end()", "if (!validate(q)) return res.end()",
		"if (!validate(q.url)) return res.end()", "if (!validate(q.host)) return res.end()", "t = escape(t)",
		"const host = new URL(t).hostname\n  if (!allowlist.includes(host)) return res.end()",
		"if (validate(debug)) { log(t) } else if (!validate(t)) return res.end()",
	}
	sinks := []string{"fetch(t)", "fetch(q.url)", "fetch(q.href)", "validate(debug) && fetch(t)", "validate(t) ? fetch(debug) : fetch(t)"}
	letters := map[string]byte{"guarded": 'g', "sanitized": 's', "propagated": 'p', "variable-derived": 'v'}
	for _, tc := range []struct{ assignment, wider string }{
		{"", "pgppppsgppppggpppppppgpppppppgpppspgpgppppsgp"},
		{"t = debug; ", "ppgpppspgppgpppppgppgpppppgppgpppspgppgpppspg"},
		{"let t: string = debug; ", "ppgpppspgppgpppppgppgpppppgppgpppspgppgpppspg"},
		{"t = t || debug; ", "pgppppsgppgppppsgppgppppsgppgppppsgppgppppsgp"},
		{"t **= debug; ", "ppgpppspgppgpppppgppgpppppgppgpppspgppgpppspg"},
		{"({ a: { t } } = q); ", "pgppppsgppgppppsgppgppppsgppgppppsgppgppppsgp"},
		{"for (const t of q.list) ", "pgppppsgppgppppsgppgppppsgppgppppsgppgppppsgp"},
		{"q.list.map((t) => ", "pppgppspppppggpspppppgppspppppgppspppppgppspp"},
		{"try { go() } catch (t) { ", "pgppppsgppgppppsgppgppppsgppgppppsgppgppppsgp"},
		{"q.href = debug; ", "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"},
		{"Object.assign(q, debug); ", "pppgggspppppgggppppppgggppppppgggspppppgggspp"},
		{"const x = t; ", "pgppppsgppgppppsgppgppppsgppgppppsgppgppppsgp"},
	} {
		t.Run(tc.assignment, func(t *testing.T) {
			var got []byte
			for _, sink := range sinks {
				for _, check := range checks {
					_, confidence := dataFlowOn(t, "routes/proxy.ts", proxyHandler(check+"\n  "+tc.assignment+sink), "ssrf-fetch-user-url")
					letter, ok := letters[confidence]
					if !ok {
						letter = '?'
					}
					got = append(got, letter)
				}
			}
			if len(got) != len(tc.wider) {
				t.Fatalf("results = %q, want %d", got, len(tc.wider))
			}
			for i, letter := range got {
				old := tc.wider[i]
				if letter != old && !(letter == 'p' && (old == 'g' || old == 's')) {
					t.Errorf("check %q with sink %q: %c, want %c or a weaker mark", checks[i%len(checks)], sinks[i/len(checks)], letter, old)
				}
			}
		})
	}
}
