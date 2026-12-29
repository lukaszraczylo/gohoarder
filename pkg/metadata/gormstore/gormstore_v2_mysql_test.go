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
	"github.com/testcontainers/testcontainers-go/modules/mysql"
	"github.com/testcontainers/testcontainers-go/wait"
	"gorm.io/gorm"
)

type MySQLV2IntegrationTestSuite struct {
	GORMStoreV2TestSuite
	container *mysql.MySQLContainer
}

func (s *MySQLV2IntegrationTestSuite) SetupSuite() {
	ctx := context.Background()

	container, err := mysql.Run(ctx, "mysql:8.0",
		mysql.WithDatabase("testdb"),
		mysql.WithUsername("testuser"),
		mysql.WithPassword("testpass"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("port: 3306  MySQL Community Server").
				WithOccurrence(1).
				WithStartupTimeout(60*time.Second),
		),
	)
	s.Require().NoError(err)
	s.container = container
}

func (s *MySQLV2IntegrationTestSuite) TearDownSuite() {
	if s.container != nil {
		ctx := context.Background()
		err := s.container.Terminate(ctx)
		s.NoError(err)
	}
}

func (s *MySQLV2IntegrationTestSuite) SetupTest() {
	s.ctx = context.Background()

	connStr, err := s.container.ConnectionString(s.ctx, "parseTime=true", "loc=UTC")
	s.Require().NoError(err)

	cfg := Config{
		Driver:          "mysql",
		DSN:             connStr,
		MaxOpenConns:    10,
		MaxIdleConns:    5,
		ConnMaxLifetime: 3600 * time.Second,
		LogLevel:        "silent",
	}

	s.store, err = NewV2(cfg)
	s.Require().NoError(err)
	s.Require().NotNil(s.store)
}

func (s *MySQLV2IntegrationTestSuite) TearDownTest() {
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
			"registries",
		}

		// FOREIGN_KEY_CHECKS is per connection, so truncate on one pinned connection.
		err := s.store.db.Connection(func(tx *gorm.DB) error {
			if err := tx.Exec("SET FOREIGN_KEY_CHECKS = 0").Error; err != nil {
				return err
			}
			defer tx.Exec("SET FOREIGN_KEY_CHECKS = 1")
			for _, table := range tables {
				if err := tx.Exec("TRUNCATE TABLE " + table).Error; err != nil {
					return err
				}
			}
			return nil
		})
		s.Require().NoError(err)

		defaultRegistries := []RegistryModel{
			{Name: "npm", DisplayName: "NPM Registry", UpstreamURL: "https://registry.npmjs.org", Enabled: true, ScanByDefault: true},
			{Name: "pypi", DisplayName: "PyPI", UpstreamURL: "https://pypi.org", Enabled: true, ScanByDefault: true},
			{Name: "go", DisplayName: "Go Modules", UpstreamURL: "https://proxy.golang.org", Enabled: true, ScanByDefault: true},
		}
		for _, reg := range defaultRegistries {
			s.store.db.Create(&reg)
		}

		_ = s.store.loadRegistryCache()

		_ = s.store.Close()
	}
}

func TestMySQLV2IntegrationTestSuite(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration tests in short mode")
	}

	suite.Run(t, new(MySQLV2IntegrationTestSuite))
}

func (s *MySQLV2IntegrationTestSuite) Test_MySQLV2_SpecificFeatures() {
	// Test that we're actually using MySQL
	// VERSION() is a bare number ("8.0.46"); the server flavour is in version_comment.
	var comment string
	err := s.store.db.Raw("SELECT @@version_comment").Scan(&comment).Error
	s.NoError(err)
	s.Contains(comment, "MySQL")
}

func (s *MySQLV2IntegrationTestSuite) Test_MySQLV2_NoPartitioning() {
	// Partitioning is PostgreSQL only.
	s.Nil(s.store.partitionManager)
}

func (s *MySQLV2IntegrationTestSuite) Test_MySQLV2_HighConcurrency() {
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

	concurrency := 15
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

func (s *MySQLV2IntegrationTestSuite) Test_MySQLV2_JSON() {
	meta := map[string]string{
		"author":      "Test Author",
		"license":     "MIT",
		"description": "Test package",
		"keywords":    "test,mysql,json",
	}

	pkg := &metadata.Package{
		Registry:     "npm",
		Name:         "json-test",
		Version:      "1.0.0",
		StorageKey:   "npm/json-test/1.0.0.tgz",
		Size:         1000,
		CachedAt:     time.Now(),
		LastAccessed: time.Now(),
		Metadata:     meta,
	}

	err := s.store.SavePackage(s.ctx, pkg)
	s.NoError(err)

	retrieved, err := s.store.GetPackage(s.ctx, "npm", "json-test", "1.0.0")
	s.NoError(err)
	s.NotNil(retrieved.Metadata)
	s.Equal("MIT", retrieved.Metadata["license"])
	s.Equal("Test Author", retrieved.Metadata["author"])
}

func (s *MySQLV2IntegrationTestSuite) Test_MySQLV2_TransactionRollback() {
	pkg := &metadata.Package{
		Registry:     "npm",
		Name:         "tx-test",
		Version:      "1.0.0",
		StorageKey:   "npm/tx-test/1.0.0.tgz",
		Size:         1000,
		CachedAt:     time.Now(),
		LastAccessed: time.Now(),
	}
	err := s.store.SavePackage(s.ctx, pkg)
	s.NoError(err)

	err = s.store.db.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&PackageModel{}).
			Where("registry_id = ? AND name = ? AND version = ?",
				s.store.registryCache["npm"], "tx-test", "1.0.0").
			Update("access_count", gorm.Expr("access_count + ?", 1))
		if result.Error != nil {
			return result.Error
		}

		invalidModel := &PackageModel{
			RegistryID:   9999,
			Name:         "invalid",
			Version:      "1.0.0",
			StorageKey:   "invalid",
			Size:         100,
			CachedAt:     time.Now(),
			LastAccessed: time.Now(),
		}
		return tx.Create(invalidModel).Error
	})

	s.Error(err)

	retrieved, err := s.store.GetPackage(s.ctx, "npm", "tx-test", "1.0.0")
	s.NoError(err)
	s.Equal(int64(0), retrieved.DownloadCount)
}

func (s *MySQLV2IntegrationTestSuite) Test_MySQLV2_CharacterSet() {
	pkg := &metadata.Package{
		Registry:     "npm",
		Name:         "unicode-test-世界-🚀",
		Version:      "1.0.0",
		StorageKey:   "npm/unicode-test/1.0.0.tgz",
		Size:         1000,
		CachedAt:     time.Now(),
		LastAccessed: time.Now(),
		Metadata: map[string]string{
			"description": "Test with emoji 🎉 and Chinese 中文",
		},
	}

	err := s.store.SavePackage(s.ctx, pkg)
	s.NoError(err)

	retrieved, err := s.store.GetPackage(s.ctx, "npm", "unicode-test-世界-🚀", "1.0.0")
	s.NoError(err)
	s.Equal("unicode-test-世界-🚀", retrieved.Name)
	s.Contains(retrieved.Metadata["description"], "🎉")
	s.Contains(retrieved.Metadata["description"], "中文")
}
