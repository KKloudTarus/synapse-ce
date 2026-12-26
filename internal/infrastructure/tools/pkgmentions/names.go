package pkgmentions

import "strings"

// otherNames are what commands and settings call well-known packages. Lock files do not list these.
var otherNames = map[string]map[string][]string{
	"pypi": {
		"ansible-core":    {"ansible"},
		"apache-airflow":  {"airflow"},
		"attrs":           {"attr"},
		"gitpython":       {"git"},
		"argon2-cffi":     {"argon2PasswordHasher"},
		"aws-sam-cli":     {"sam"},
		"awscli":          {"aws"},
		"awsebcli":        {"eb"},
		"azure-cli":       {"az"},
		"bcrypt":          {"BCryptPasswordHasher", "BCryptSHA256PasswordHasher"},
		"cx-oracle":       {"oracle"},
		"dbt-core":        {"dbt"},
		"django":          {"manage"}, // manage.py is in the project, and starts Django
		"httpie":          {"http", "https"},
		"jupyterlab":      {"jupyter"},
		"mssql-django":    {"mssql"},
		"mysqlclient":     {"mysql"},
		"nose":            {"nosetests"},
		"notebook":        {"jupyter"},
		"oracledb":        {"oracle"},
		"pip-tools":       {"pip-compile", "pip-sync"},
		"psycopg":         {"postgres", "postgresql", "postgis"},
		"psycopg2":        {"postgres", "postgresql", "postgis"},
		"psycopg2-binary": {"postgres", "postgresql", "postgis"},
		"asyncpg":         {"postgres", "postgresql"},
		"pylibmc":         {"PyLibMCCache"},
		"pymemcache":      {"PyMemcacheCache"},
		"supervisor":      {"supervisord", "supervisorctl"},
		"twisted":         {"twistd", "trial"},
	},
	"npm": {
		"mysql2": {"mysql"}, "pg": {"postgres", "postgresql"}, "sqlite3": {"sqlite"}, "better-sqlite3": {"sqlite"},
		"tedious": {"mssql"}, "oracledb": {"oracle"},
	},
	"gem": {
		"bundler-audit": {"bundle-audit"}, "capistrano": {"cap"}, "mysql2": {"mysql"}, "pg": {"postgres", "postgresql", "postgis"},
		"rack": {"rackup"}, "railties": {"rails"}, "rspec-core": {"rspec"}, "sqlite3": {"sqlite"},
	},
	"composer": {"league/flysystem-aws-s3-v3": {"s3"}, "league/flysystem-ftp": {"ftp"}, "league/flysystem-sftp-v3": {"sftp"}, "predis/predis": {"redis"}},
}

// prefixes are what a setting leaves out of a package name: eslint-plugin-react is react there.
var prefixes = map[string][]string{
	"pypi": {"django-", "djangorestframework-", "python-", "mkdocs-", "sphinxcontrib-"},
	"npm": {"eslint-plugin-", "eslint-config-", "babel-plugin-", "babel-preset-", "prettier-plugin-", "postcss-", "gulp-",
		"stylelint-config-", "remark-", "rehype-", "jest-environment-", "grunt-contrib-", "grunt-"},
}

// loaded are the prefixes of plugins that the main program finds among the installed packages, without any setting.
var loaded = map[string][]string{
	"pypi": {"pytest-", "flake8-", "pylint-", "hypothesis-"},
	"npm":  {"karma-"},
}

// optional are packages that another one loads when they are installed, without being told to.
var optional = map[string]map[string]bool{
	"pypi": {
		"aiodns": true, "brotli": true, "brotlicffi": true, "cchardet": true, "chardet": true, "charset-normalizer": true,
		"cryptography": true, "email-validator": true, "hiredis": true, "httptools": true, "lxml": true, "openpyxl": true,
		"orjson": true, "pillow": true, "pyarrow": true, "pyopenssl": true, "python-dotenv": true, "python-multipart": true,
		"simplejson": true, "tables": true, "ujson": true, "uvloop": true, "watchfiles": true, "websockets": true,
		"wsproto": true, "xlrd": true, "xlsxwriter": true,
	},
	"npm": {
		"bufferutil": true, "canvas": true, "encoding": true, "fsevents": true, "less": true, "node-sass": true, "pg-native": true,
		"sass": true, "sass-embedded": true, "sharp": true, "stylus": true, "utf-8-validate": true,
	},
	"gem": {"bootsnap": true, "nokogiri": true, "oj": true},
}

// OtherNames returns the names of a package in commands and settings that its own name does not tell. An empty one means
// that the package can run without being named.
func OtherNames(purlType, pkg string) []string {
	name := strings.ToLower(strings.TrimSpace(pkg))
	if purlType == "pypi" {
		name = strings.NewReplacer("_", "-", ".", "-").Replace(name)
	}
	names := append([]string(nil), otherNames[purlType][name]...)
	unscoped := name[strings.LastIndexByte(name, '/')+1:]
	for _, prefix := range prefixes[purlType] {
		if rest, ok := strings.CutPrefix(unscoped, prefix); ok && rest != "" {
			names = append(names, rest)
		}
	}
	if scope, rest, ok := strings.Cut(name, "/"); ok && purlType == "npm" && (rest == "eslint-plugin" || rest == "eslint-config") {
		names = append(names, scope) // plugins: ["@typescript-eslint"]
	}
	if rest, ok := strings.CutPrefix(name, "djangorestframework"); ok && purlType == "pypi" {
		names = append(names, "rest_framework"+rest)
	}
	if scope, rest, _ := strings.Cut(name, "/"); purlType == "npm" && scope == "@babel" {
		names = append(names, scope+"/"+strings.TrimPrefix(strings.TrimPrefix(rest, "preset-"), "plugin-"))
	}
	if optional[purlType][name] {
		names = append(names, "")
	}
	for _, prefix := range loaded[purlType] {
		if strings.HasPrefix(name, prefix) {
			names = append(names, "")
		}
	}
	return names
}
