"""Default metadata for C# rule specifications."""


def rule(**fields):
    fields.setdefault("lang", "cs")
    fields.setdefault("owasp", "")
    fields.setdefault("effort", 15)
    fields.setdefault("tags", ["sast", "csharp"])
    fields.setdefault("cat_desc", fields["desc"])
    fields.setdefault("skip", "commentOnlyLine")
    return fields
