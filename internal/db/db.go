package db

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type DBPool interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
	Close()
	Ping(ctx context.Context) error
}

var (
	Pool         DBPool
	WebPool      DBPool // web requests: statements end after webStatementTimeout
	ReplicaPool  DBPool
	dbRetryCount = 15
	dbRetryDelay = 1 * time.Second
	poolCreator  = func(ctx context.Context, config *pgxpool.Config) (DBPool, error) {
		return pgxpool.NewWithConfig(ctx, config)
	}
)

// webStatementTimeout is below the 60s a request may take, so an expensive public filter
// cannot hold a connection for long. Sync jobs use Pool and have no such limit.
const webStatementTimeout = "30s"

// dsnQuoter escapes a value for a single-quoted libpq keyword/value pair.
var dsnQuoter = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

// keywordDSN quotes every value: an unquoted password containing a space or a
// quote would break the string or smuggle in extra connection keywords.
func keywordDSN(host, port, user, password, name, sslMode string) string {
	var b strings.Builder
	for _, kv := range [][2]string{{"host", host}, {"port", port}, {"user", user}, {"password", password}, {"dbname", name}, {"sslmode", sslMode}} {
		if kv[1] != "" {
			b.WriteString(kv[0] + "='" + dsnQuoter.Replace(kv[1]) + "' ")
		}
	}
	return strings.TrimSpace(b.String())
}

func InitDB() error {
	sslMode := os.Getenv("DB_SSLMODE")
	if sslMode == "" {
		sslMode = "prefer"
	}
	if sslMode == "disable" {
		slog.Warn("DATABASE SECURITY ALERT: DB_SSLMODE is set to 'disable'. ALL database traffic is UNENCRYPTED and vulnerable to interception.", "ssl_mode", sslMode)
	}

	dbHost := os.Getenv("DB_HOST")
	dbPort := os.Getenv("DB_PORT")
	slog.Info("Connecting to primary database...", "host", dbHost, "port", dbPort, "ssl", sslMode)

	dsn := keywordDSN(dbHost, dbPort, os.Getenv("DB_USER"), os.Getenv("DB_PASSWORD"), os.Getenv("DB_NAME"), sslMode)

	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("unable to parse database URL: %w", err)
	}

	// Set connection pool configuration limits
	poolConfig.MaxConns = 25
	poolConfig.MinConns = 5
	poolConfig.MaxConnLifetime = 30 * time.Minute
	poolConfig.MaxConnIdleTime = 15 * time.Minute

	Pool, err = poolCreator(context.Background(), poolConfig)
	if err != nil {
		return fmt.Errorf("unable to create connection pool: %w", err)
	}

	webConfig := poolConfig.Copy()
	webConfig.MaxConns = 15
	webConfig.MinConns = 2
	// Not a startup parameter: PgBouncer refuses connections with unknown ones.
	webConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET statement_timeout = '"+webStatementTimeout+"'")
		return err
	}
	WebPool, err = poolCreator(context.Background(), webConfig)
	if err != nil {
		return fmt.Errorf("unable to create web connection pool: %w", err)
	}

	// Wait for database to be ready
	var pingErr error
	for i := 0; i < dbRetryCount; i++ {
		pingErr = Pool.Ping(context.Background())
		if pingErr == nil {
			break
		}
		time.Sleep(dbRetryDelay)
	}
	if pingErr != nil {
		return fmt.Errorf("database connection failed after retries: %w", pingErr)
	}

	// Setup database read-replica (Item 11)
	replicaHost := os.Getenv("DB_REPLICA_HOST")
	if replicaHost != "" {
		replicaPort := os.Getenv("DB_REPLICA_PORT")
		if replicaPort == "" {
			replicaPort = os.Getenv("DB_PORT")
		}
		replicaUser := os.Getenv("DB_REPLICA_USER")
		if replicaUser == "" {
			replicaUser = os.Getenv("DB_USER")
		}
		replicaPassword := os.Getenv("DB_REPLICA_PASSWORD")
		if replicaPassword == "" {
			replicaPassword = os.Getenv("DB_PASSWORD")
		}
		replicaName := os.Getenv("DB_REPLICA_NAME")
		if replicaName == "" {
			replicaName = os.Getenv("DB_NAME")
		}

		replicaDSN := keywordDSN(replicaHost, replicaPort, replicaUser, replicaPassword, replicaName, sslMode)

		replicaConfig, err := pgxpool.ParseConfig(replicaDSN)
		if err != nil {
			slog.Warn("Unable to parse database replica URL. Falling back to primary pool.", "error", err)
			ReplicaPool = Pool
		} else {
			replicaConfig.MaxConns = 15
			replicaConfig.MinConns = 3
			replicaConfig.MaxConnLifetime = 30 * time.Minute
			replicaConfig.MaxConnIdleTime = 15 * time.Minute

			replicaCandidate, err := poolCreator(context.Background(), replicaConfig)
			if err != nil {
				slog.Warn("Unable to create database replica pool. Falling back to primary pool.", "error", err)
				ReplicaPool = Pool
			} else {
				var pingErr error
				for i := 0; i < dbRetryCount; i++ {
					pingErr = replicaCandidate.Ping(context.Background())
					if pingErr == nil {
						break
					}
					time.Sleep(dbRetryDelay)
				}
				if pingErr != nil {
					slog.Warn("Database replica connection failed after retries. Falling back to primary pool.", "error", pingErr)
					replicaCandidate.Close()
					ReplicaPool = Pool
				} else {
					ReplicaPool = replicaCandidate
					slog.Info("Database read-replica connection pool initialized successfully.", "host", replicaHost)
				}
			}
		}
	} else {
		slog.Info("DB_REPLICA_HOST not set. Routing read queries to primary database pool.")
		ReplicaPool = Pool
	}

	if err := migrateFunc(context.Background()); err != nil {
		return fmt.Errorf("migration failed: %w", err)
	}

	return nil
}

func CloseDB() {
	if ReplicaPool != nil && ReplicaPool != Pool {
		ReplicaPool.Close()
	}
	if WebPool != nil {
		WebPool.Close()
	}
	if Pool != nil {
		Pool.Close()
	}
}
