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

// sameNamed are modules that projects often import without installing them, such as a fallback for an old Python or the
// tools of a build. Only one distribution provides each.
var sameNamed = words(`
_pytest attr attrs cffi chardet colorama coverage cython docutils exceptiongroup hypothesis importlib_metadata
	importlib_resources ipython mock mypy nose packaging pip pkg_resources platformdirs pygments pytest requests
	setuptools simplejson six sphinx toml tomli tomli_w tox tqdm typing_extensions ujson wheel`)

// stdlib are the modules of Python 3.14 and of the versions before it, back to 2.7, in lower case.
var stdlib = words(`
	__builtin__ __future__ __main__ _thread abc aifc annotationlib antigravity anydbm argparse array ast asynchat
	asyncio asyncore atexit audioop base64 basehttpserver bdb binascii binhex bisect builtins bz2 calendar cgi
	cgihttpserver cgitb chunk cmath cmd code codecs codeop collections colorsys commands compileall compression
	concurrent configparser contextlib contextvars cookie cookielib copy copy_reg copyreg cpickle cprofile crypt
	cstringio csv ctypes curses dataclasses datetime dbhash dbm decimal difflib dis distutils doctest dumbdbm
	dummy_thread dummy_threading email encodings ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch
	formatter fractions ftplib functools gc gdbm genericpath getopt getpass gettext glob graphlib grp gzip hashlib
	heapq hmac hotshot html htmlentitydefs htmlparser http httplib idlelib imaplib imghdr imp importlib inspect io
	ipaddress itertools json keyword lib2to3 linecache locale logging lzma macpath mailbox mailcap marshal math md5
	mimetools mimetypes mimewriter mmap modulefinder msilib msvcrt multiprocessing netrc new nis nntplib nt ntpath
	nturl2path numbers opcode operator optparse os ossaudiodev parser pathlib pdb pickle pickletools pipes pkgutil
	platform plistlib popen2 poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data
	pyexpat queue quopri random re readline reprlib resource rlcompleter robotparser runpy sched secrets select
	selectors sets sha shelve shlex shutil signal simplehttpserver simplexmlrpcserver site smtpd smtplib sndhdr
	socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics statvfs string stringio
	stringprep struct subprocess sunau symbol symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile
	termios textwrap this thread threading time timeit tkinter tkmessagebox token tokenize tomllib trace traceback
	tracemalloc tty turtle turtledemo types typing unicodedata unittest urllib urllib2 urlparse user userdict
	userlist userstring uu uuid venv warnings wave weakref webbrowser whichdb winreg winsound wsgiref xdrlib xml
	xmlrpc xmlrpclib zipapp zipfile zipimport zlib zoneinfo`)

// stdlibParts are distributions that provide or feed modules of the standard library, for a Python that lacks them.
var stdlibParts = map[string][]string{
	"asynchat": {"pyasynchat"}, "asyncore": {"pyasyncore"}, "audioop": {"audioop-lts"}, "builtins": {"future"},
	"cgi": {"legacy-cgi"}, "cgitb": {"legacy-cgi"}, "concurrent": {"futures"}, "configparser": {"future"},
	"copyreg": {"future"}, "curses": {"windows-curses"}, "distutils": {"setuptools"}, "enum": {"enum34"},
	"html": {"future"}, "http": {"future"}, "imp": {"zombie-imp"}, "queue": {"future"},
	"readline": {"pyreadline", "pyreadline3"}, "reprlib": {"future"}, "smtpd": {"smtpd"}, "socketserver": {"future"},
	"tkinter": {"future"}, "winreg": {"future"}, "xmlrpc": {"future"}, "zoneinfo": {"tzdata"},
}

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

// ownersOf looks for the distribution of each external module among the declared and the other locked ones.
func ownersOf(external []string, declared, locked map[string]bool) owners {
	names, dists := map[string]bool{}, map[string]bool{}
	for _, installed := range []map[string]bool{declared, locked} {
		for dist := range installed {
			dists[normalizeDistribution(dist)] = true
			for _, name := range ImportCandidates(dist) {
				names[name] = true
			}
		}
	}
	out := owners{some: map[string]bool{}}
	for _, module := range external {
		module = strings.ToLower(module)
		if stdlib[module] {
			out.some["standard-"+normalizeDistribution(module)] = true
			for _, dist := range stdlibParts[module] {
				out.some[dist] = true
			}
			continue
		}
		explained := names[module] || sameNamed[module]
		if !names[module] {
			// Without what tells that a distribution is for Python, its name is often the one of the module.
			name := normalizeDistribution(module)
			for _, dist := range []string{"python-" + name, "py-" + name, "py" + name, name + "-python", name + "-py"} {
				if dists[dist] {
					out.some[dist] = true
					explained = true
				}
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
