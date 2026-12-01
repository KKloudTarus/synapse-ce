package postgres

// SQLSTATEs a foreign key raises.
const (
	sqlStateForeignKeyViolation = "23503" // foreign_key_violation
	sqlStateRestrictViolation   = "23001" // restrict_violation
)

// isForeignKeyBlock reports whether code means a referencing row blocked a delete or a key update
// of the row it references. PostgreSQL 17 and older report that as 23503 for every referential
// action. PostgreSQL 18 reports an ON DELETE/ON UPDATE RESTRICT action as 23001 restrict_violation
// (release notes E.7.2, commit 086c84b23) and keeps 23503 for NO ACTION. An insert or update that
// names a missing parent is 23503 on every version; a site that maps only that case compares
// against sqlStateForeignKeyViolation, because 23001 would mean the opposite there.
func isForeignKeyBlock(code string) bool {
	return code == sqlStateForeignKeyViolation || code == sqlStateRestrictViolation
}
