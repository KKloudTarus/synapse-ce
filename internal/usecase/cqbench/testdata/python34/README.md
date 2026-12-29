# Python quality comparison panel

This replacement panel covers six Python rules for #2107 and #2272. The
historical files and labels were unavailable. These examples preserve the
reported 17 pairs and the 0x10 vs 16 case. The other examples and the rule
mix are new. Results apply only to this panel.

Use the 34 Python files as inputs. Keep labels.json and this guide outside
the directory under analysis. Each pair shares a filename stem. For each
`_positive.py` file, expect exactly one finding at the file, rule and one-based
line in labels.json. For each `_control.py` file, expect zero findings. Its
rule and line identify the comparison site. Each rationale explains why
the example meets or avoids the criterion.

| Rule | Pairs | Positive criterion | Control criterion |
| --- | ---: | --- | --- |
| python-duplicate-dict-key | 4 | Two entries collapse into one key | Both keys survive |
| python-mutable-default-argument | 3 | Calls share a mutable default | The default is immutable |
| python-eq-none | 3 | Equality or inequality with None | Identity or negated identity |
| python-compare-bool-literal | 2 | A boolean is compared to True or False | Direct value or negation |
| python-mutable-class-attribute | 3 | Instances share a mutable class attribute | The shared value is immutable |
| python-broad-except | 2 | A handler catches Exception or BaseException | It catches the expected specific exception |

The labels come from Python semantics and the published rule criteria.
Check dictionary cardinality with CPython ast.literal_eval on the assignment
value. For other pairs inspect the default, comparison, class assignment or
exception handler at the labelled line. Freeze these expectations before
running either analysis. Score each analysis independently so a shared miss
cannot count as success.
