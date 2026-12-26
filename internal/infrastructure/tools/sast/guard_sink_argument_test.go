package sast

import (
	"strings"
	"testing"
)

// A request call reads several values, but only its address decides where the request goes. A check on the
// address counts although the line also names a body or a callback parameter, and a check on one of those
// never counts for the address.
func TestGuardCoversTheAddressOfARequest(t *testing.T) {
	const reject = " return res.sendStatus(400)"
	const onTarget, onData = "if (!allowlist.includes(target))" + reject, "if (!allowlist.includes(data))" + reject
	const onDebug, onURL = "const q = req.query; if (!validate(q.debug))" + reject, "const q = req.query; if (!validate(q.url))" + reject
	const guarded, propagated = "guarded: target ", "propagated: target "
	for _, tc := range []struct{ name, check, sink, want string }{
		{"literal body", onTarget, "await axios.post(target, { a: 1 })", guarded},
		{"body argument", onTarget, "await axios.post(target, data)", guarded},
		{"body option", onTarget, "await fetch(target, { body: data })", guarded},
		{"callback parameter", onTarget, "fetch(target).then(data => res.json(data))", guarded},

		{"put body with a result", onTarget, "const r = await axios.put(target, { a: data, ...data }, { timeout: 5 })", guarded},
		{"encoded body", onTarget, "await fetch(target, { method: 'POST', 'body': JSON.stringify({ a: data }) })", guarded},
		{"template body", onTarget, "await axios.post(target, `a=${data}, b`)", guarded},
		{"address in a template", onTarget, "await axios.post(`${target}/url, ${`b`}`, data)", guarded},
		{"untagged template before url", onTarget, "await axios.request({ data: `${data}`, url: target }   )", guarded},
		{"encoded template", onTarget, "await axios.post(target, JSON.stringify(`${data}`))", guarded},
		{"object form", onTarget, "await axios.request({ url: target, method: 'post', data })", guarded},
		{"object form with the body first", onTarget, "await axios.request({ data: data, url: target })", guarded},
		{"get with a body", onTarget, "await axios.get(target, { data })", guarded},
		{"call open at the end of the line", onTarget, "await fetch(target, { body: data,\n    method: 'POST' })", guarded},
		{"body on the next line", onTarget, "await axios.post(target,\n    data)", guarded},
		{"comment after the call", onTarget, "await axios.post(target, data) // forward data", guarded},
		{"check on the sink line", "", "if (validate(target)) await axios.post(target, data)", guarded},

		{"parameters in brackets", onTarget, "fetch(target).then((data, i) => { log(data); res.json(data) })", guarded},
		{"typed parameter", onTarget, "fetch(target).then((data: Response) => res.json(data))", guarded},
		{"destructured parameter", onTarget, "axios.get(target).then(({ data }) => res.json(data))", guarded},
		{"function parameter", onTarget, "fetch(target).then(function (data) { res.json(data) })", guarded},
		{"parameter with a default", onTarget, "fetch(target).then((data = {}) => res.json(data))", guarded},
		{"second callback", onTarget, "fetch(target).then(r => r.json()).then(data => res.json(data))", guarded},
		{"callback open at the end of the line", onTarget, "fetch(target).then(data => {\n    res.json(data)\n  })", guarded},

		{"address without a check", "", "await axios.post(target, data)", propagated},
		{"check on the other value", onData, "await fetch(target)", propagated},
		{"check on the body argument", onData, "await axios.post(target, data)", propagated},
		{"check on the body option", onData, "await fetch(target, { body: data })", propagated},
		{"check on the body in an object form", onData, "await axios.request({ data, url: target })", "interprocedural: target "},
		{"check on the name of a callback parameter", onData, "fetch(target).then(data => res.json(data))", propagated},
		{"check words in the body", "", "return axios.post(target, data.userId)", propagated},
		{"check words beside a body with a default", "", "return axios.post(target, data || {}, { headers: { a: userId } })", propagated},

		{"check of another member than the address", onDebug, "await axios.post(q.url, q)", "propagated: q "},
		{"member checked for another argument", onDebug, "fetch(q.url, q).then(data => res.json(data))", "propagated: q "},
		{"member of the address checked", onURL, "await axios.post(q.url, q)", "guarded: q "},

		{"both values in the address", onTarget, "await fetch(target + data)", "propagated: data "},
		{"both values in the address, other check", onData, "await fetch(target + data)", propagated},
		{"both values in a template", onTarget, "await fetch(`${target}/url/${data}`)", "propagated: data "},
		{"both values in the address and a body", onTarget, "await axios.post(target + data, data)", "propagated: data "},
		{"both values checked", onTarget + "\n  " + onData, "await fetch(target + data)", "guarded: "},
		{"replaced on the sink line", onTarget, "target = data; await axios.post(target, data)", "propagated: data "},
		{"replaced before the sink line", onTarget + "\n  target = data", "await axios.post(target, target)", "propagated: target "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev, _ := dataFlowOn(t, "routes/proxy.ts", postHandler(tc.check, tc.sink), "ssrf-fetch-user-url")
			if !strings.HasPrefix(ev, tc.want) {
				t.Fatalf("evidence %q, want prefix %q", ev, tc.want)
			}
		})
	}
}

// Where an argument can still decide the address, or where the line does not show which argument it is,
// every value on the line needs its own check.
func TestUncertainRequestArgumentsStillNeedACheck(t *testing.T) {
	for _, tc := range []struct{ name, sink string }{
		{"options from the request", "await fetch(target, data)"},
		{"axios options from the request", "await axios.get(target, data)"},
		{"third argument", "await axios.post(target, {}, data)"},
		{"base address", "await axios.get(target, { baseURL: data })"},
		{"proxy beside a body", "await axios.get(target, { data, proxy: data })"},
		{"options spread", "await fetch(target, { ...data })"},
		{"argument spread", "await axios.post(target, ...data)"},
		{"spread before the body", "await axios.post(...url(target), data)"},
		{"body key of the other client", "await axios.get(target, { body: data })"},
		{"property of a configuration literal", "await axios.request({ url: target, data }.data)"},
		{"property of an options literal", "await fetch(target, { body: data }.body)"},
		{"tagged template before url", "await axios.request({ data: tag`${data}`, url: target })"},
		{"spaced template tag", "await axios.post(target, client.tag `${data}`)"},
		{"computed template tag", "await axios.post(target, tags[key]`${data}`)"},
		{"request in the body", "await axios.post(target, await load(data))"},
		{"assignment in the body", "for (;;) await axios.post(target, target = data)"},
		{"second request in a callback", "fetch(target).then(data => fetch(data))"},
		{"second request on the line", "await axios.post(target, data); await axios(data)"},
		{"value of the request in a callback", "fetch(target).then(r => save(r, data))"},
		{"value after a callback", "fetch(target).then(data => 1, save(data))"},
		{"value after a callback block", "fetch(target).then(function (data) { return 1 } + data)"},
		{"parameter with a default", "fetch(target).then((r = data) => r)"},
		{"renamed member of a parameter", "fetch(target).then(({ data: r }) => save(data))"},
		{"callback before the call", "list.map(data => fetch(target + data))"},
		{"regular expression", "await axios.post(target.replace(/[)]/, data), 1)"},
		{"parameter name inside another name", "fetch(target).then(d => save(data, d))"},
		{"parameter name at the end of another name", "fetch(target).then(ta => save(data, ta))"},
		{"object without a url option", "await axios.request({ uri: target, data, id: url })"},
		{"value after the last callback", "fetch(target).then(data => 1).then(save(data))"},
		{"url option beside an address", "await axios.get(other, { url: target, data })"},
		{"address is a caught value", "try { go() } catch (target) { await axios.post(target, data) }"},
		{"check of an unrelated name", "if (target) await axios.post(other, data)"},
		{"checked value in a header", "await axios.request({ url: other, headers: { a: target }, data })"},
		{"address replaced by an unknown value", "target = other; await axios.post(target, data)"},
		{"address replaced by a pattern", "({ a: target } = other); await axios.post(target, data)"},
		{"address is a callback parameter", "urls.map(target => axios.post(target, data))"},
		{"address is one of the parameters", "urls.map((target, i) => axios.post(target, data))"},
		{"address is a loop variable", "for (const target of urls) await axios.post(target, data)"},
		{"address is a function parameter", "urls.map(function (target) { axios.post(target, data) })"},
		{"nested template in the address", "await fetch(`${target}/url${a ? `, { body: ${data}` : ''}`)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := postHandler("if (!allowlist.includes(target)) return res.sendStatus(400)", tc.sink)
			if ev, got := dataFlowOn(t, "routes/proxy.ts", src, "ssrf-fetch-user-url"); got == "guarded" || got == "sanitized" {
				t.Fatalf("a value without a check is hidden: %s", ev)
			}
		})
	}
}

// The argument order is known for the JavaScript clients only, and only for the address of a request. The
// same text in another language or for another kind of sink keeps every value.
func TestRequestArgumentsAreReadForJavaScriptRequestsOnly(t *testing.T) {
	const check = "if (!allowlist.includes(target)) return res.sendStatus(400)"
	for _, tc := range []struct{ name, path, src, rule string }{
		{"python function named fetch", "app.py", "\n@app.route(\"/proxy\")\ndef proxy():\n    target = request.args.get(\"url\")\n    data = request.args.get(\"data\")\n" +
			"    if not validate(target):\n        abort(400)\n    return fetch(target, {\"body\": data})\n", "ssrf-fetch-user-url"},
		{"python requests", "app.py", "\n@app.route(\"/proxy\")\ndef proxy():\n    url = request.args.get(\"url\")\n    data = request.args.get(\"data\")\n" +
			"    if not validate(url):\n        abort(400)\n    return requests.post(url, data)\n", "generic-ssrf-request-url"},
		{"query text in a body", "routes/proxy.js", postHandler(check, "await axios.post(target, `SELECT * FROM t WHERE a = '${data}'`)"), "template-sql-interpolation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ev, got := dataFlowOn(t, tc.path, tc.src, tc.rule); got != "propagated" {
				t.Fatalf("confidence = %q, want propagated; evidence: %s", got, ev)
			}
		})
	}
}

// The guard in the evidence is the source line, also when the sink line holds the check.
func TestSinkLineGuardIsQuotedInFull(t *testing.T) {
	const sink = "if (validate(target)) await axios.post(target, data)"
	ev, _ := dataFlowOn(t, "routes/proxy.js", postHandler("", sink), "ssrf-fetch-user-url")
	if !strings.Contains(ev, "guard=line 6: "+sink+";") {
		t.Fatalf("evidence does not quote the line: %s", ev)
	}
}

func postHandler(check, sink string) string {
	return "\nrouter.post(\"/proxy\", async (req, res) => {\n  let target = req.body.url\n  const data = req.body.data\n  " + check + "\n  " + sink + "\n})\n"
}
