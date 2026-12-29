//go:build integration
// +build integration

package gormstore

import (
	"context"
	"testing"
	"time"

	"github.com/lukaszraczylo/gohoarder/pkg/metadata"
	"github.com/stretchr/testify/suite"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

type PostgresV2IntegrationTestSuite struct {
	GORMStoreV2TestSuite
	container *postgres.PostgresContainer
}

func (s *PostgresV2IntegrationTestSuite) SetupSuite() {
	ctx := context.Background()

	container, err := postgres.Run(ctx, "postgres:16-alpine",
		postgres.WithDatabase("testdb"),
		postgres.WithUsername("testuser"),
		postgres.WithPassword("testpass"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	s.Require().NoError(err)
	s.container = container
}

func (s *PostgresV2IntegrationTestSuite) TearDownSuite() {
	if s.container != nil {
		ctx := context.Background()
		err := s.container.Terminate(ctx)
		s.NoError(err)
	}
}

func (s *PostgresV2IntegrationTestSuite) SetupTest() {
	s.ctx = context.Background()

	connStr, err := s.container.ConnectionString(s.ctx)
	s.Require().NoError(err)

	cfg := Config{
		Driver:          "postgres",
		DSN:             connStr + "sslmode=disable",
		MaxOpenConns:    10,
		MaxIdleConns:    5,
		ConnMaxLifetime: 3600 * time.Second,
		LogLevel:        "silent",
	}

	s.store, err = NewV2(cfg)
	s.Require().NoError(err)
	s.Require().NotNil(s.store)
}

func (s *PostgresV2IntegrationTestSuite) TearDownTest() {
	if s.store != nil {
		tables := []string{
			"download_events",
			"download_stats_hourly",
			"download_stats_daily",
			"audit_log",
			"cve_bypasses",
			"scan_results",
			"package_vulnerabilities",
			"vulnerabilities",
			"package_metadata",
			"packages",
		}

		for _, table := range tables {
			s.store.db.Exec("TRUNCATE TABLE " + table + " CASCADE")
		}

		_ = s.store.Close()
	}
}

func TestPostgresV2IntegrationTestSuite(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration tests in short mode")
	}

	suite.Run(t, new(PostgresV2IntegrationTestSuite))
}

func (s *PostgresV2IntegrationTestSuite) Test_PostgresV2_SpecificFeatures() {
	var version string
	err := s.store.db.Raw("SELECT version()").Scan(&version).Error
	s.NoError(err)
	s.Contains(version, "PostgreSQL")
}

func (s *PostgresV2IntegrationTestSuite) Test_PostgresV2_Partitioning() {
	s.NotNil(s.store.partitionManager)

	info, err := s.store.partitionManager.GetPartitionInfo()
	s.NoError(err)
	s.NotNil(info)

	downloadPartitions := info["download_events_partitions"].(int64)
	s.Greater(downloadPartitions, int64(0))

	auditPartitions := info["audit_log_partitions"].(int64)
	s.Greater(auditPartitions, int64(0))
}

func (s *PostgresV2IntegrationTestSuite) Test_PostgresV2_HighConcurrency() {
	pkg := &metadata.Package{
		Registry:     "npm",
		Name:         "concurrent-test",
		Version:      "1.0.0",
		StorageKey:   "npm/concurrent-test/1.0.0.tgz",
		Size:         1000,
		CachedAt:     time.Now(),
		LastAccessed: time.Now(),
	}
	err := s.store.SavePackage(s.ctx, pkg)
	s.NoError(err)

	concurrency := 20
	done := make(chan bool, concurrency)

	for i := 0; i < concurrency; i++ {
		go func() {
			s.NoError(s.store.UpdateDownloadCount(s.ctx, "npm", "concurrent-test", "1.0.0"))
			done <- true
		}()
	}

	for i := 0; i < concurrency; i++ {
		<-done
	}

	retrieved, err := s.store.GetPackage(s.ctx, "npm", "concurrent-test", "1.0.0")
	s.NoError(err)
	s.Equal(int64(concurrency), retrieved.DownloadCount)
}

func (s *PostgresV2IntegrationTestSuite) Test_PostgresV2_JSONB() {
	meta := map[string]string{
		"author":      "Test Author",
		"license":     "MIT",
		"description": "Test package",
		"keywords":    "test,postgres,jsonb",
	}

	pkg := &metadata.Package{
		Registry:     "npm",
		Name:         "jsonb-test",
		Version:      "1.0.0",
		StorageKey:   "npm/jsonb-test/1.0.0.tgz",
		Size:         1000,
		CachedAt:     time.Now(),
		LastAccessed: time.Now(),
		Metadata:     meta,
	}

	err := s.store.SavePackage(s.ctx, pkg)
	s.NoError(err)

	retrieved, err := s.store.GetPackage(s.ctx, "npm", "jsonb-test", "1.0.0")
	s.NoError(err)
	s.NotNil(retrieved.Metadata)
	s.Equal("MIT", retrieved.Metadata["license"])
	s.Equal("Test Author", retrieved.Metadata["author"])
}
