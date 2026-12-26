package pyreach

import "strings"

// curatedImports maps well-known PyPI DISTRIBUTION names to their real top-level IMPORT name, where the two
// differ (the common cases static normalization alone would miss). Keys are normalized distribution names. A missing
// entry leaves an import without an owner, and ownersOf then keeps every package from a negative verdict.
var curatedImports = map[string][]string{
	"apache-airflow":                 {"airflow"},
	"apache-flink":                   {"pyflink"},
	"appengine-python-standard":      {"google"},
	"attrs":                          {"attr", "attrs"},
	"awesome-slugify":                {"slugify"},
	"beautifulsoup4":                 {"bs4"},
	"biopython":                      {"bio"},
	"discord-py":                     {"discord"},
	"django-allauth":                 {"allauth"},
	"django-cors-headers":            {"corsheaders"},
	"django-debug-toolbar":           {"debug_toolbar"},
	"django-environ":                 {"environ"},
	"django-filter":                  {"django_filters"},
	"django-haystack":                {"haystack"},
	"django-oauth-toolkit":           {"oauth2_provider"},
	"django-rest-knox":               {"knox"},
	"django-sendgrid-v5":             {"sendgrid_backend"},
	"djangorestframework":            {"rest_framework"},
	"djangorestframework-simplejwt":  {"rest_framework_simplejwt"},
	"dnspython":                      {"dns"},
	"docker-py":                      {"docker"},
	"environ-config":                 {"environ"},
	"factory-boy":                    {"factory"},
	"faiss-cpu":                      {"faiss"},
	"faiss-gpu":                      {"faiss"},
	"faiss-gpu-cu11":                 {"faiss"},
	"faiss-gpu-cu12":                 {"faiss"},
	"farm-haystack":                  {"haystack"},
	"file-magic":                     {"magic"},
	"gitpython":                      {"git"},
	"google-generativeai":            {"google"},
	"googleapis-common-protos":       {"google"},
	"grpc-google-iam-v1":             {"google"},
	"grpcio":                         {"grpc"},
	"grpcio-tools":                   {"grpc_tools"},
	"haystack-ai":                    {"haystack"},
	"intel-tensorflow":               {"tensorflow"},
	"kafka-python":                   {"kafka"},
	"kafka-python-ng":                {"kafka"},
	"matplotlib":                     {"matplotlib", "mpl_toolkits", "pylab"},
	"msgpack-python":                 {"msgpack"},
	"mysql-connector":                {"mysql"},
	"mysql-connector-python":         {"mysql"},
	"mysql-connector-python-rf":      {"mysql"},
	"mysql-python":                   {"mysqldb"},
	"mysqlclient":                    {"mysqldb"},
	"onnxruntime-directml":           {"onnxruntime"},
	"onnxruntime-gpu":                {"onnxruntime"},
	"onnxruntime-openvino":           {"onnxruntime"},
	"onnxruntime-rocm":               {"onnxruntime"},
	"onnxruntime-training":           {"onnxruntime"},
	"opencv-contrib-python":          {"cv2"},
	"opencv-contrib-python-headless": {"cv2"},
	"opencv-python":                  {"cv2"},
	"opencv-python-headless":         {"cv2"},
	"paho-mqtt":                      {"paho"},
	"pillow":                         {"pil"},
	"pillow-simd":                    {"pil"},
	"protobuf":                       {"google"},
	"psycopg2-binary":                {"psycopg2"},
	"py-cord":                        {"discord"},
	"pycrypto":                       {"crypto"},
	"pycryptodome":                   {"crypto"},
	"pycryptodomex":                  {"cryptodome"},
	"pygobject":                      {"gi"},
	"pyjwt":                          {"jwt"},
	"pymongo":                        {"pymongo", "bson", "gridfs"},
	"pymupdf":                        {"fitz", "pymupdf"},
	"pymysql":                        {"pymysql"},
	"pynacl":                         {"nacl"},
	"pyopenssl":                      {"openssl"},
	"pyserial":                       {"serial"},
	"pysocks":                        {"socks", "sockshandler"},
	"pytest":                         {"pytest", "_pytest", "py"},
	"python-dateutil":                {"dateutil"},
	"python-docx":                    {"docx"},
	"python-dotenv":                  {"dotenv"},
	"python-jose":                    {"jose"},
	"python-json-logger":             {"pythonjsonlogger"},
	"python-ldap":                    {"ldap"},
	"python-magic":                   {"magic"},
	"python-magic-bin":               {"magic"},
	"python-memcached":               {"memcache"},
	"python-multipart":               {"multipart", "python_multipart"},
	"python-pptx":                    {"pptx"},
	"python-slugify":                 {"slugify"},
	"python-telegram-bot":            {"telegram"},
	"pywin32":                        {"win32api", "win32con", "win32file", "pythoncom", "win32com"},
	"pyyaml":                         {"yaml"},
	"pyzmq":                          {"zmq"},
	"scikit-image":                   {"skimage"},
	"scikit-learn":                   {"sklearn"},
	"setuptools":                     {"setuptools", "pkg_resources"},
	"social-auth-app-django":         {"social_django"},
	"tensorflow-cpu":                 {"tensorflow"},
	"tensorflow-gpu":                 {"tensorflow"},
	"tensorflow-intel":               {"tensorflow"},
	"tensorflow-macos":               {"tensorflow"},
	"tensorflow-rocm":                {"tensorflow"},
	"tf-nightly":                     {"tensorflow"},
	"tf-nightly-cpu":                 {"tensorflow"},
	"tf-nightly-gpu":                 {"tensorflow"},
	"typing-extensions":              {"typing_extensions"},
	"umap-learn":                     {"umap"},
	"unicode-slugify":                {"slugify"},
	"urllib3-future":                 {"urllib3"},
	"websocket-client":               {"websocket"},
	"wxpython":                       {"wx"},
}

// namespaces are modules that many distributions share, with the start of the names of these.
var namespaces = map[string]string{
	"airflow": "apache-airflow-", "aws_cdk": "aws-cdk-", "azure": "azure-", "backports": "backports-", "google": "google-",
	"jaraco": "jaraco-", "llama_index": "llama-index-", "opentelemetry": "opentelemetry-", "ruamel": "ruamel-",
	"snowflake": "snowflake-", "sphinxcontrib": "sphinxcontrib-", "zope": "zope-",
}

// No interpreter version is known. Only exempt common, case-sensitive names shared across
// the supported versions. A version-specific or platform-specific import may need a backport.
var stdlib = words(`
	__future__ __main__ abc argparse array ast atexit base64 bdb binascii bisect bz2 calendar cmath cmd code codecs
	codeop collections colorsys compileall contextlib copy csv ctypes datetime decimal difflib dis doctest email
	encodings errno filecmp fileinput fnmatch fractions ftplib functools gc getopt getpass gettext glob gzip hashlib
	heapq hmac imaplib importlib inspect io itertools json keyword linecache locale logging mailbox marshal math
	mimetypes mmap modulefinder multiprocessing netrc numbers opcode operator optparse os pickle pickletools pkgutil
	platform plistlib pprint profile pstats py_compile pyclbr pydoc random re runpy sched shelve shlex shutil signal
	site smtplib socket sqlite3 ssl stat string stringprep struct subprocess symtable sys sysconfig tabnanny tarfile
	tempfile textwrap this threading time timeit token tokenize trace traceback types unicodedata unittest urllib
	uuid warnings wave weakref webbrowser wsgiref xml zipfile zipimport zlib`)

func words(text string) map[string]bool {
	set := map[string]bool{}
	for _, word := range strings.Fields(text) {
		set[word] = true
	}
	return set
}

// owners says which declared distributions can own an import that no known name explains.
type owners struct {
	any  bool            // a module belongs to an unknown distribution, which can be each of them
	some map[string]bool // by normalized distribution name
}

func (o owners) canOwn(dist string) bool { return o.any || o.some[normalizeDistribution(dist)] }

// ownersOf looks for the distribution of each external module among the declared packages.
func ownersOf(external []string, declared map[string]bool) owners {
	if len(external) == 0 {
		return owners{}
	}
	names, dists := map[string]bool{}, map[string]bool{}
	for dist := range declared {
		dists[normalizeDistribution(dist)] = true
		for _, name := range ImportCandidates(dist) {
			names[name] = true
		}
	}
	out := owners{some: map[string]bool{}}
	for _, module := range external {
		if stdlib[module] {
			continue
		}
		module = strings.ToLower(module)
		explained := names[module]
		// A matching distribution does not rule out another package sharing the same module.
		name := normalizeDistribution(module)
		for _, dist := range []string{"python-" + name, "py-" + name, "py" + name, name + "-python", name + "-py"} {
			if dists[dist] {
				out.some[dist] = true
				explained = true
			}
		}
		if prefix, shared := namespaces[module]; shared {
			for dist := range dists {
				if strings.HasPrefix(dist, prefix) {
					out.some[dist] = true
					explained = true
				}
			}
		}
		if !explained {
			out.any = true
		}
	}
	return out
}

// ImportCandidates returns the plausible top-level import names for a PyPI distribution name — the curated
// mapping when known, always PLUS the normalized forms (lowercased; separators → "_" and separators
// removed). Generous by design: matching on any candidate biases an uncertain package toward "reachable"
// (safe), so a not-reachable verdict requires that NONE of these names is imported. Import names are
// compared case-insensitively downstream via the lowercased scan set, so all candidates are lowercased.
func ImportCandidates(dist string) []string {
	d := strings.ToLower(strings.TrimSpace(dist))
	if d == "" {
		return nil
	}
	set := map[string]bool{}
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" {
			set[s] = true
		}
	}
	for _, c := range curatedImports[normalizeDistribution(d)] {
		add(strings.ToLower(c))
	}
	// Normalized fallbacks: PyPI treats "-", "_", "." as equivalent in a distribution name.
	repl := strings.NewReplacer("-", "_", ".", "_")
	add(repl.Replace(d))                                           // foo-bar → foo_bar
	add(strings.NewReplacer("-", "", ".", "", "_", "").Replace(d)) // foo-bar → foobar
	add(d)                                                         // verbatim
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	return out
}
