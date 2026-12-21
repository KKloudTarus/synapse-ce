package sast

// jsLineMemoMaxLines bounds the distinct JavaScript lines one file remembers. Past it the scan evaluates
// every new line as before, so a large file of unique lines retains at most this many entries.
const jsLineMemoMaxLines = 4096

// jsLineKey is one JavaScript line as the rules see it: the raw text and the lexed code view. The lexer
// carries state across lines, so the same raw text can lex differently and both halves form the key.
type jsLineKey struct{ raw, code string }

// jsLineMemo remembers, for each distinct line of one file, the rules jsRuleMatches accepted, as ascending
// rule indices. Most lines match nothing and store a nil slice. The memo is valid only inside one
// scanLines call, because every gate in front of jsRuleMatches is fixed for the whole file.
type jsLineMemo struct {
	seen map[jsLineKey][]int32
}

// jsLineResult is the memo's answer for one line: either a replay of a stored line, or a recording of a
// new one. A line that can neither replay nor record evaluates every rule.
type jsLineResult struct {
	replay  bool
	matched []int32 // the stored indices when replaying, the indices found so far when recording
	next    int     // the replay cursor into matched
	record  bool
}

// begin starts one line: a replay when the line was seen, a recording while the memo has room.
func (m *jsLineMemo) begin(raw, code string) jsLineResult {
	if hits, ok := m.seen[jsLineKey{raw: raw, code: code}]; ok {
		return jsLineResult{replay: true, matched: hits}
	}
	return jsLineResult{record: len(m.seen) < jsLineMemoMaxLines}
}

// replayed answers jsRuleMatches for rule index ri from the stored line. Rules are visited in ascending
// order and every line of the file reaches the same rules, so the cursor only moves forward.
func (r *jsLineResult) replayed(ri int) bool {
	if r.next < len(r.matched) && int(r.matched[r.next]) == ri {
		r.next++
		return true
	}
	return false
}

// recordMatch notes that rule index ri matched a line being recorded.
func (r *jsLineResult) recordMatch(ri int) {
	if r.record {
		r.matched = append(r.matched, int32(ri))
	}
}

// finish stores a recorded line once its rule loop has run to the end.
func (m *jsLineMemo) finish(raw, code string, r jsLineResult) {
	if !r.record {
		return
	}
	if m.seen == nil {
		m.seen = make(map[jsLineKey][]int32)
	}
	m.seen[jsLineKey{raw: raw, code: code}] = r.matched
}
