package manager

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	"github.com/netbirdio/netbird/management/internals/shared/db"
)

const (
	// EnvTrafficEventsSQLiteFile overrides the SQLite database file used for network_traffic_events.
	// Relative paths are resolved against the management data directory.
	EnvTrafficEventsSQLiteFile = "NB_TRAFFIC_EVENTS_SQLITE_FILE"

	defaultTrafficEventsSQLiteFile = "traffic_events.db"
)

// OpenEventsConn opens a dedicated WAL-mode SQLite connection for high-volume
// network_traffic_events when mainConn uses SQLite, keeping flow_settings on mainConn.
// For PostgreSQL deployments, it returns mainConn directly so no extra DSN is needed.
// The second return value is true when the caller owns and must close the returned connection.
func OpenEventsConn(ctx context.Context, dataDir string, mainConn *db.Conn) (*db.Conn, bool, error) {
	if mainConn == nil {
		return nil, false, fmt.Errorf("main database connection is required")
	}
	if mainConn.Engine() != db.SqliteStoreEngine {
		return mainConn, false, nil
	}

	file := defaultTrafficEventsSQLiteFile
	if envFile := strings.TrimSpace(os.Getenv(EnvTrafficEventsSQLiteFile)); envFile != "" {
		file = envFile
	}

	dsn := appendTrafficEventsSQLiteParams(file)
	conn, err := db.OpenSqliteFile(ctx, dataDir, dsn)
	if err != nil {
		return nil, false, fmt.Errorf("open traffic flow SQLite database: %w", err)
	}

	if err := conn.AutoMigrate(&trafficflow.TrafficEvent{}); err != nil {
		_ = conn.Close()
		return nil, false, fmt.Errorf("migrate traffic flow SQLite database: %w", err)
	}

	log.WithContext(ctx).Infof("opened dedicated SQLite database for network_traffic_events (%s)", file)
	return conn, true, nil
}

func appendTrafficEventsSQLiteParams(storeFile string) string {
	filePath, rawQuery, hasQuery := strings.Cut(storeFile, "?")
	parsed, _ := url.ParseQuery(rawQuery)

	var defaults []string
	if parsed.Get("_journal_mode") == "" {
		defaults = append(defaults, "_journal_mode=WAL")
	}
	if parsed.Get("_synchronous") == "" {
		defaults = append(defaults, "_synchronous=NORMAL")
	}
	if parsed.Get("_busy_timeout") == "" && parsed.Get("_timeout") == "" {
		defaults = append(defaults, "_busy_timeout=30000")
	}

	parts := defaults
	if hasQuery && rawQuery != "" {
		parts = append(parts, rawQuery)
	}
	if len(parts) == 0 {
		return filePath
	}
	return filePath + "?" + strings.Join(parts, "&")
}
