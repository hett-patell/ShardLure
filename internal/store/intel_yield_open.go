package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"time"
)

// ReadSevenDayIntelYieldFile runs the same report as the dashboard, without
// opening a writable Store. Normal WAL locking/visibility is intentional;
// an immutable SQLite URI would silently ignore recent committed WAL rows.
func ReadSevenDayIntelYieldFile(ctx context.Context, path string, endExclusive time.Time) (SevenDayIntelYieldReport, error) {
	var empty SevenDayIntelYieldReport
	if err := CheckDatabaseOwner(path); err != nil {
		return empty, err
	}
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return empty, fmt.Errorf("intel yield: database does not exist; use an existing sensor database")
		}
		return empty, ErrDatabaseAccess
	}
	dsn, err := sqliteFileURI(path, url.Values{
		"mode":    {"ro"},
		"_pragma": {"busy_timeout(3000)", "query_only(ON)", "trusted_schema(OFF)"},
	})
	if err != nil {
		return empty, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return empty, ErrDatabaseAccess
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		if ctx.Err() != nil {
			return empty, ctx.Err()
		}
		return empty, ErrDatabaseAccess
	}
	return (&Store{db: db}).SevenDayIntelYield(ctx, endExclusive)
}
