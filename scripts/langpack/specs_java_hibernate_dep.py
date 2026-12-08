try:
    from java_rule_defaults import quality_rule as r
except ModuleNotFoundError:
    from scripts.langpack.java_rule_defaults import quality_rule as r

HB = "https://docs.jboss.org/hibernate/orm/current/javadocs/"

# Java quality pack: Hibernate Session method deprecations.
RULES = [
    r(id="java-hibernate-saveorupdate", title="Session.saveOrUpdate()", desc="saveOrUpdate is deprecated in Hibernate 6.",
      rationale="Session.saveOrUpdate is deprecated in favor of the JPA merge/persist semantics.", remediation="Use merge() or persist().",
      source=HB, re=r"\.saveOrUpdate\s*\(", nc="session.saveOrUpdate(entity);", c="session.merge(entity);"),
    r(id="java-hibernate-load", title="Session.load(Class, id)", desc="Session.load is deprecated in Hibernate 6.",
      rationale="Session.load is deprecated in favor of getReference (lazy) / get (eager).", remediation="Use getReference() or byId().getReference().",
      source=HB, re=r"\.load\s*\(\s*\w+\.class", nc="User u = session.load(User.class, id);", c="User u = session.getReference(User.class, id);"),
]
