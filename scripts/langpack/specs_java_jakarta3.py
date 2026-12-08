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


# Java quality pack: javax -> jakarta migration (Jakarta EE 9+), remaining EE packages.
RULES = [
    jakarta("jws", "jws", "WebService"),
    jakarta("batch", "batch", "api.Batchlet"),
    jakarta("security-enterprise", "security.enterprise", "SecurityContext"),
    jakarta("decorator", "decorator", "Decorator"),
    jakarta("interceptor", "interceptor", "AroundInvoke"),
]
