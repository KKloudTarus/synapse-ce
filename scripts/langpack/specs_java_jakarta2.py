try:
    from java_rule_defaults import quality_rule as r
except ModuleNotFoundError:
    from scripts.langpack.java_rule_defaults import quality_rule as r

JAKARTA = "https://jakarta.ee/blogs/javax-jakartaee-namespace-ecosystem-progress/"


def jakarta(name, pkg, sample):
    return r(id="java-javax-" + name, title="javax." + pkg + " namespace",
             desc="The javax." + pkg + " packages were renamed to jakarta." + pkg + ".",
             rationale="Jakarta EE 9+ renamed the javax.* enterprise namespace to jakarta.*.",
             remediation="Migrate to the jakarta." + pkg + " namespace.", source=JAKARTA,
             re=r"import\s+javax\." + pkg.replace(".", r"\.") + r"\.",
             nc="import javax." + pkg + "." + sample + ";",
             c="import jakarta." + pkg + "." + sample + ";")


# Java quality pack: javax -> jakarta namespace migration (Jakarta EE 9+), remaining specs.
RULES = [
    jakarta("transaction", "transaction", "Transactional"),
    jakarta("json", "json", "JsonObject"),
    jakarta("websocket", "websocket", "server.ServerEndpoint"),
    jakarta("el", "el", "ELProcessor"),
    jakarta("enterprise", "enterprise", "context.ApplicationScoped"),
]
