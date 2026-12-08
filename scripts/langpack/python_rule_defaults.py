"""Default metadata for Python rule specifications."""


def security_rule(**fields):
    fields.setdefault("lang", "py")
    fields.setdefault("owasp", "")
    fields.setdefault("effort", 15)
    fields.setdefault("tags", ["sast", "python", "security"])
    fields.setdefault("cat_desc", fields["desc"])
    fields.setdefault("skip", "commentOnlyLine")
    return fields


def rule(**fields):
    fields.setdefault("lang", "py")
    fields.setdefault("owasp", "")
    fields.setdefault("effort", 15)
    fields.setdefault("tags", ["sast", "python"])
    fields.setdefault("cat_desc", fields["desc"])
    fields.setdefault("skip", "commentOnlyLine")
    return fields


def bug_rule(**fields):
    fields.setdefault("lang", "py")
    fields.setdefault("owasp", "")
    fields.setdefault("effort", 15)
    fields.setdefault("tags", ["sast", "python"])
    fields.setdefault("cat_desc", fields["desc"])
    fields.setdefault("skip", "commentOnlyLine")
    fields.setdefault("type", "bug")
    fields.setdefault("qual", "rel")
    fields.setdefault("sev", "medium")
    fields.setdefault("cwe", "")
    return fields
