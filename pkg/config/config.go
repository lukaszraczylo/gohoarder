// Package config defines the typed configuration schema and loader for
// GoHoarder, sourced from YAML files and environment variables.
package config

import (
	"fmt"
	"time"
)

// Config is the main configuration struct
type Config struct {
	Metadata   MetadataConfig   `mapstructure:"metadata" json:"metadata"`
	Logging    LoggingConfig    `mapstructure:"logging" json:"logging"`
	Storage    StorageConfig    `mapstructure:"storage" json:"storage"`
	Handlers   HandlersConfig   `mapstructure:"handlers" json:"handlers"`
	Cache      CacheConfig      `mapstructure:"cache" json:"cache"`
	Server     ServerConfig     `mapstructure:"server" json:"server"`
	Security   SecurityConfig   `mapstructure:"security" json:"security"`
	Network    NetworkConfig    `mapstructure:"network" json:"network"`
	Prewarming PrewarmingConfig `mapstructure:"prewarming" json:"prewarming"`
	Auth       AuthConfig       `mapstructure:"auth" json:"auth"`
	Metrics    MetricsConfig    `mapstructure:"metrics" json:"metrics"`
}

// ServerConfig contains HTTP server configuration
type ServerConfig struct {
	Host string    `mapstructure:"host" json:"host"`
	TLS  TLSConfig `mapstructure:"tls" json:"tls"`
	// AllowedOrigins is the WebSocket Origin allowlist. Each entry is either
	// an exact origin (e.g. "https://app.example.com") or a wildcard host
	// pattern (e.g. "https://*.example.com"). When empty, only same-origin
	// WebSocket upgrades are allowed.
	AllowedOrigins []string      `mapstructure:"allowed_origins" json:"allowed_origins"`
	Port           int           `mapstructure:"port" json:"port"`
	ReadTimeout    time.Duration `mapstructure:"read_timeout" json:"read_timeout"`
	WriteTimeout   time.Duration `mapstructure:"write_timeout" json:"write_timeout"`
	IdleTimeout    time.Duration `mapstructure:"idle_timeout" json:"idle_timeout"`
	ReadBufferSize int           `mapstructure:"read_buffer_size" json:"read_buffer_size"` // bytes; caps the request line plus headers
}

// TLSConfig contains TLS/HTTPS configuration
type TLSConfig struct {
	CertFile string `mapstructure:"cert_file" json:"cert_file"`
	KeyFile  string `mapstructure:"key_file" json:"key_file"`
	Enabled  bool   `mapstructure:"enabled" json:"enabled"`
}

// StorageConfig contains storage backend configuration
type StorageConfig struct {
	Options    map[string]interface{} `mapstructure:"options" json:"options"`
	SMB        SMBConfig              `mapstructure:"smb" json:"smb"`
	NFS        NFSConfig              `mapstructure:"nfs" json:"nfs"`
	Backend    string                 `mapstructure:"backend" json:"backend"`
	Path       string                 `mapstructure:"path" json:"path"`
	Filesystem FilesystemConfig       `mapstructure:"filesystem" json:"filesystem"`
	S3         S3Config               `mapstructure:"s3" json:"s3"`
}

// NFSConfig contains NFS-specific storage configuration. The path is taken
// from StorageConfig.Path (mount point). This struct only carries flags
// specific to NFS semantics. SyncWrites pointer-bool so absent config
// defaults to true (durable by default).
type NFSConfig struct {
	SyncWrites *bool `mapstructure:"sync_writes" json:"sync_writes"`
}

// FilesystemConfig contains local filesystem storage configuration
type FilesystemConfig struct {
	BasePath string `mapstructure:"base_path" json:"base_path"`
}

// S3Config contains S3-compatible storage configuration
type S3Config struct {
	Endpoint        string `mapstructure:"endpoint" json:"endpoint"`                 // Optional: for MinIO, etc.
	Region          string `mapstructure:"region" json:"region"`                     // AWS region (e.g., us-east-1)
	Bucket          string `mapstructure:"bucket" json:"bucket"`                     // S3 bucket name
	Prefix          string `mapstructure:"prefix" json:"prefix"`                     // Optional: key prefix
	AccessKeyID     string `mapstructure:"access_key_id" json:"access_key_id"`       // AWS access key
	SecretAccessKey string `mapstructure:"secret_access_key" json:"-"`               // AWS secret key (not serialized)
	ForcePathStyle  bool   `mapstructure:"force_path_style" json:"force_path_style"` // For MinIO compatibility
	UseSSL          bool   `mapstructure:"use_ssl" json:"use_ssl"`                   // Deprecated: use endpoint with https://
}

// SMBConfig contains SMB/CIFS storage configuration
type SMBConfig struct {
	Host     string `mapstructure:"host" json:"host"`
	Share    string `mapstructure:"share" json:"share"`
	Username string `mapstructure:"username" json:"username"`
	Password string `mapstructure:"password" json:"-"` // Don't serialize secrets
	Domain   string `mapstructure:"domain" json:"domain"`
}

// MetadataConfig contains metadata store configuration
type MetadataConfig struct {
	Backend    string           `mapstructure:"backend" json:"backend"`
	Connection string           `mapstructure:"connection" json:"connection"`
	LogLevel   string           `mapstructure:"log_level" json:"log_level"` // "silent", "error", "warn", "info"
	PostgreSQL PostgreSQLConfig `mapstructure:"postgresql" json:"postgresql"`

	SQLite SQLiteConfig `mapstructure:"sqlite" json:"sqlite"`

	MySQL MySQLConfig `mapstructure:"mysql" json:"mysql"`

	// GORM-specific settings
	MaxOpenConns    int `mapstructure:"max_open_conns" json:"max_open_conns"`
	MaxIdleConns    int `mapstructure:"max_idle_conns" json:"max_idle_conns"`
	ConnMaxLifetime int `mapstructure:"conn_max_lifetime" json:"conn_max_lifetime"` // seconds
}

// SQLiteConfig contains SQLite-specific configuration
type SQLiteConfig struct {
	Path    string `mapstructure:"path" json:"path"`
	WALMode bool   `mapstructure:"wal_mode" json:"wal_mode"`
}

// PostgreSQLConfig contains PostgreSQL-specific configuration
type PostgreSQLConfig struct {
	Host     string `mapstructure:"host" json:"host"`
	Database string `mapstructure:"database" json:"database"`
	User     string `mapstructure:"user" json:"user"`
	Password string `mapstructure:"password" json:"-"`
	SSLMode  string `mapstructure:"ssl_mode" json:"ssl_mode"`
	Port     int    `mapstructure:"port" json:"port"`
}

// MySQLConfig contains MySQL/MariaDB-specific configuration
type MySQLConfig struct {
	Host      string `mapstructure:"host" json:"host"`
	Database  string `mapstructure:"database" json:"database"`
	User      string `mapstructure:"user" json:"user"`
	Password  string `mapstructure:"password" json:"-"` // Don't serialize
	Charset   string `mapstructure:"charset" json:"charset"`
	Port      int    `mapstructure:"port" json:"port"`
	ParseTime bool   `mapstructure:"parse_time" json:"parse_time"`
}

// DefaultMetadataTTL is the freshness window for metadata pages. It stays below the 72h
// release-age gate clients apply, so a cached page never hides the entries the gate reads.
const DefaultMetadataTTL = 24 * time.Hour

// DefaultReadBufferSize is the HTTP server read buffer. Fiber's own 8192 rejects browsers
// that send OIDC session cookies plus a long Referer or URL with 431.
const DefaultReadBufferSize = 16384

// ttlOverrideRegistries maps each accepted cache.ttl_overrides key to its registry name.
var ttlOverrideRegistries = map[string]string{"npm": "npm", "pypi": "pypi", "pip": "pypi", "go": "go"}

// MetadataTTLOverrides returns the per-registry metadata freshness TTLs keyed by registry name.
func (c CacheConfig) MetadataTTLOverrides() map[string]time.Duration {
	out := make(map[string]time.Duration, len(c.TTLOverrides))
	for key, ttl := range c.TTLOverrides {
		out[ttlOverrideRegistries[key]] = ttl
	}
	return out
}

// DefaultIdleTTL is how long a cached item can go unrequested before cleanup removes it.
const DefaultIdleTTL = 7 * 24 * time.Hour

// DefaultDeletedRetention is how long a soft-deleted package row is kept before cleanup purges it.
const DefaultDeletedRetention = 30 * 24 * time.Hour

// CacheConfig contains cache management configuration
type CacheConfig struct {
	TTLOverrides    map[string]time.Duration `mapstructure:"ttl_overrides" json:"ttl_overrides"`
	DefaultTTL      time.Duration            `mapstructure:"default_ttl" json:"default_ttl"`
	CleanupInterval time.Duration            `mapstructure:"cleanup_interval" json:"cleanup_interval"`
	IdleTTL         time.Duration            `mapstructure:"idle_ttl" json:"idle_ttl"` // 0 disables idle eviction
	// DeletedRetention is how long soft-deleted package rows stay before cleanup purges them; 0 keeps them forever.
	DeletedRetention time.Duration `mapstructure:"deleted_retention" json:"deleted_retention"`
	MaxSizeBytes     int64         `mapstructure:"max_size_bytes" json:"max_size_bytes"`
	PerProjectQuota  int64         `mapstructure:"per_project_quota" json:"per_project_quota"`
}

// SecurityConfig contains security scanning configuration
type SecurityConfig struct {
	BlockOnSeverity    string                  `mapstructure:"block_on_severity" json:"block_on_severity"`
	AllowedPackages    []string                `mapstructure:"allowed_packages" json:"allowed_packages"`
	IgnoredCVEs        []string                `mapstructure:"ignored_cves" json:"ignored_cves"`
	Scanners           ScannersConfig          `mapstructure:"scanners" json:"scanners"`
	BlockThresholds    VulnerabilityThresholds `mapstructure:"block_thresholds" json:"block_thresholds"`
	RescanInterval     time.Duration           `mapstructure:"rescan_interval" json:"rescan_interval"`
	RescanActiveWindow time.Duration           `mapstructure:"rescan_active_window" json:"rescan_active_window"` // rescan only packages accessed within this window; 0 = all
	RescanConcurrency  int                     `mapstructure:"rescan_concurrency" json:"rescan_concurrency"`     // scans run in parallel per rescan cycle; <1 = 1
	ScanRetryInterval  time.Duration           `mapstructure:"scan_retry_interval" json:"scan_retry_interval"`   // wait before retrying a scan that failed on infrastructure; 0 = 5m
	ScanWaitTimeout    time.Duration           `mapstructure:"scan_wait_timeout" json:"scan_wait_timeout"`       // how long a first download waits for its scan; 0 = 30s
	MinFreeBytes       int64                   `mapstructure:"min_free_bytes" json:"min_free_bytes"`             // defer scans while the temp dir has less free space; 0 = off
	FailClosed         bool                    `mapstructure:"fail_closed" json:"fail_closed"`                   // refuse packages whose scan failed on infrastructure
	Enabled            bool                    `mapstructure:"enabled" json:"enabled"`
	ScanOnDownload     bool                    `mapstructure:"scan_on_download" json:"scan_on_download"`
	RescanOnAccess     bool                    `mapstructure:"rescan_on_access" json:"rescan_on_access"` // rescan a stale cache hit before serving it; needs rescan_interval
	UpdateDBOnStartup  bool                    `mapstructure:"update_db_on_startup" json:"update_db_on_startup"`
}

// VulnerabilityThresholds defines max allowed vulnerabilities per severity
type VulnerabilityThresholds struct {
	Critical int `mapstructure:"critical" json:"critical"` // Max critical vulns (0 = block any)
	High     int `mapstructure:"high" json:"high"`         // Max high vulns
	Medium   int `mapstructure:"medium" json:"medium"`     // Max medium vulns
	Low      int `mapstructure:"low" json:"low"`           // Max low vulns (-1 = unlimited)
}

// ScannersConfig contains individual scanner configurations
type ScannersConfig struct {
	Trivy       TrivyConfig       `mapstructure:"trivy" json:"trivy"`
	GHSA        GHSAConfig        `mapstructure:"ghsa" json:"ghsa"`
	OSV         OSVConfig         `mapstructure:"osv" json:"osv"`
	Static      StaticConfig      `mapstructure:"static" json:"static"`
	Grype       GrypeConfig       `mapstructure:"grype" json:"grype"`
	Govulncheck GovulncheckConfig `mapstructure:"govulncheck" json:"govulncheck"`
	NpmAudit    NpmAuditConfig    `mapstructure:"npm_audit" json:"npm_audit"`
	PipAudit    PipAuditConfig    `mapstructure:"pip_audit" json:"pip_audit"`
}

// TrivyConfig contains Trivy scanner configuration
type TrivyConfig struct {
	CacheDB          string        `mapstructure:"cache_db" json:"cache_db"`
	Timeout          time.Duration `mapstructure:"timeout" json:"timeout"`
	DBUpdateInterval time.Duration `mapstructure:"db_update_interval" json:"db_update_interval"` // 0 = 6h
	Enabled          bool          `mapstructure:"enabled" json:"enabled"`
}

// OSVConfig contains OSV scanner configuration
type OSVConfig struct {
	APIURL  string        `mapstructure:"api_url" json:"api_url"`
	Timeout time.Duration `mapstructure:"timeout" json:"timeout"`
	Enabled bool          `mapstructure:"enabled" json:"enabled"`
}

// StaticConfig contains static analysis configuration
type StaticConfig struct {
	AllowedLicenses []string `mapstructure:"allowed_licenses" json:"allowed_licenses"`
	MaxPackageSize  int64    `mapstructure:"max_package_size" json:"max_package_size"`
	Enabled         bool     `mapstructure:"enabled" json:"enabled"`
	CheckChecksums  bool     `mapstructure:"check_checksums" json:"check_checksums"`
	BlockSuspicious bool     `mapstructure:"block_suspicious" json:"block_suspicious"`
}

// GrypeConfig contains Grype scanner configuration
type GrypeConfig struct {
	Enabled          bool          `mapstructure:"enabled" json:"enabled"`
	Timeout          time.Duration `mapstructure:"timeout" json:"timeout"`
	DBUpdateInterval time.Duration `mapstructure:"db_update_interval" json:"db_update_interval"` // must stay under grype's 120h max database age; 0 = 6h
}

// GovulncheckConfig contains govulncheck scanner configuration
type GovulncheckConfig struct {
	Enabled bool          `mapstructure:"enabled" json:"enabled"`
	Timeout time.Duration `mapstructure:"timeout" json:"timeout"`
}

// NpmAuditConfig contains npm audit scanner configuration
type NpmAuditConfig struct {
	Enabled bool          `mapstructure:"enabled" json:"enabled"`
	Timeout time.Duration `mapstructure:"timeout" json:"timeout"`
}

// PipAuditConfig contains pip-audit scanner configuration
type PipAuditConfig struct {
	Enabled bool          `mapstructure:"enabled" json:"enabled"`
	Timeout time.Duration `mapstructure:"timeout" json:"timeout"`
}

// GHSAConfig contains GitHub Advisory Database scanner configuration
type GHSAConfig struct {
	Token   string        `mapstructure:"token" json:"-"`
	Timeout time.Duration `mapstructure:"timeout" json:"timeout"`
	Enabled bool          `mapstructure:"enabled" json:"enabled"`
}

// AuthConfig contains authentication configuration
type AuthConfig struct {
	KeyExpiration time.Duration `mapstructure:"key_expiration" json:"key_expiration"`
	BcryptCost    int           `mapstructure:"bcrypt_cost" json:"bcrypt_cost"`
	Enabled       bool          `mapstructure:"enabled" json:"enabled"`
	AuditLog      bool          `mapstructure:"audit_log" json:"audit_log"`
}

// NetworkConfig contains network resilience configuration
type NetworkConfig struct {
	ConnectTimeout  time.Duration        `mapstructure:"connect_timeout" json:"connect_timeout"`
	ReadTimeout     time.Duration        `mapstructure:"read_timeout" json:"read_timeout"`
	WriteTimeout    time.Duration        `mapstructure:"write_timeout" json:"write_timeout"`
	MaxIdleConns    int                  `mapstructure:"max_idle_conns" json:"max_idle_conns"`
	MaxConnsPerHost int                  `mapstructure:"max_conns_per_host" json:"max_conns_per_host"`
	RateLimit       RateLimitConfig      `mapstructure:"rate_limit" json:"rate_limit"`
	CircuitBreaker  CircuitBreakerConfig `mapstructure:"circuit_breaker" json:"circuit_breaker"`
	Retry           RetryConfig          `mapstructure:"retry" json:"retry"`
}

// RateLimitConfig contains rate limiting configuration
type RateLimitConfig struct {
	PerAPIKey int `mapstructure:"per_api_key" json:"per_api_key"`
	PerIP     int `mapstructure:"per_ip" json:"per_ip"`
	BurstSize int `mapstructure:"burst_size" json:"burst_size"`
}

// CircuitBreakerConfig contains circuit breaker configuration
type CircuitBreakerConfig struct {
	Threshold     int           `mapstructure:"threshold" json:"threshold"`
	Timeout       time.Duration `mapstructure:"timeout" json:"timeout"`
	ResetInterval time.Duration `mapstructure:"reset_interval" json:"reset_interval"`
}

// RetryConfig contains retry policy configuration
type RetryConfig struct {
	MaxAttempts    int           `mapstructure:"max_attempts" json:"max_attempts"`
	InitialBackoff time.Duration `mapstructure:"initial_backoff" json:"initial_backoff"`
	MaxBackoff     time.Duration `mapstructure:"max_backoff" json:"max_backoff"`
}

// LoggingConfig contains logging configuration
type LoggingConfig struct {
	Level  string `mapstructure:"level" json:"level"`   // debug, info, warn, error
	Format string `mapstructure:"format" json:"format"` // json, pretty
}

// PrewarmingConfig controls the popular-package pre-warming worker.
type PrewarmingConfig struct {
	Interval      time.Duration `mapstructure:"interval" json:"interval"`
	MaxConcurrent int           `mapstructure:"max_concurrent" json:"max_concurrent"`
	TopPackages   int           `mapstructure:"top_packages" json:"top_packages"`
	Enabled       bool          `mapstructure:"enabled" json:"enabled"`
}

// MetricsConfig controls /metrics endpoint behaviour.
type MetricsConfig struct {
	// RequireAuth, when true and Auth.Enabled is also true, gates /metrics
	// behind RequireAuth middleware. Default false (Prometheus-friendly).
	RequireAuth bool `mapstructure:"require_auth" json:"require_auth"`
}

// HandlersConfig contains package manager handler configurations
type HandlersConfig struct {
	Go   GoHandlerConfig   `mapstructure:"go" json:"go"`
	NPM  NPMHandlerConfig  `mapstructure:"npm" json:"npm"`
	PyPI PyPIHandlerConfig `mapstructure:"pypi" json:"pypi"`
}

// GoHandlerConfig contains Go proxy configuration
type GoHandlerConfig struct {
	UpstreamProxy      string `mapstructure:"upstream_proxy" json:"upstream_proxy"`
	ChecksumDB         string `mapstructure:"checksum_db" json:"checksum_db"`
	GitCredentialsFile string `mapstructure:"git_credentials_file" json:"git_credentials_file"`
	Enabled            bool   `mapstructure:"enabled" json:"enabled"`
	VerifyChecksums    bool   `mapstructure:"verify_checksums" json:"verify_checksums"`
}

// NPMHandlerConfig contains NPM registry configuration
type NPMHandlerConfig struct {
	UpstreamRegistry string `mapstructure:"upstream_registry" json:"upstream_registry"`
	Enabled          bool   `mapstructure:"enabled" json:"enabled"`
}

// PyPIHandlerConfig contains PyPI configuration
type PyPIHandlerConfig struct {
	UpstreamURL  string `mapstructure:"upstream_url" json:"upstream_url"`
	SimpleAPIURL string `mapstructure:"simple_api_url" json:"simple_api_url"`
	Enabled      bool   `mapstructure:"enabled" json:"enabled"`
}

// Default returns a configuration with sensible defaults
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			Host:           "0.0.0.0",
			Port:           8080,
			ReadTimeout:    5 * time.Minute,
			WriteTimeout:   5 * time.Minute,
			IdleTimeout:    2 * time.Minute,
			ReadBufferSize: DefaultReadBufferSize,
			TLS: TLSConfig{
				Enabled: false,
			},
		},
		Storage: StorageConfig{
			Backend: "filesystem",
			Path:    "/var/cache/gohoarder",
			Filesystem: FilesystemConfig{
				BasePath: "/var/cache/gohoarder",
			},
		},
		Metadata: MetadataConfig{
			Backend:    "sqlite",
			Connection: "file:gohoarder.db?cache=shared&mode=rwc",
			SQLite: SQLiteConfig{
				Path:    "gohoarder.db",
				WALMode: true,
			},
		},
		Cache: CacheConfig{
			DefaultTTL:       DefaultMetadataTTL,
			CleanupInterval:  1 * time.Hour,
			IdleTTL:          DefaultIdleTTL,
			DeletedRetention: DefaultDeletedRetention,
			MaxSizeBytes:     500 * 1024 * 1024 * 1024, // 500GB
			PerProjectQuota:  50 * 1024 * 1024 * 1024,  // 50GB
		},
		Security: SecurityConfig{
			Enabled:         false,
			BlockOnSeverity: "high",
			// Default all severity caps to unlimited (-1) so the operator's
			// BlockOnSeverity decision governs by default. A zero cap means
			// "block any", which would make a single LOW vulnerability block
			// every package even though the configured default is "high".
			BlockThresholds: VulnerabilityThresholds{
				Critical: -1,
				High:     -1,
				Medium:   -1,
				Low:      -1,
			},
			Scanners: ScannersConfig{
				Trivy: TrivyConfig{
					Enabled:          false,
					Timeout:          5 * time.Minute,
					CacheDB:          "/var/lib/trivy",
					DBUpdateInterval: 6 * time.Hour,
				},
				OSV: OSVConfig{
					Enabled: false,
					APIURL:  "https://api.osv.dev/v1/query",
					Timeout: 30 * time.Second,
				},
				Static: StaticConfig{
					Enabled:         true,
					MaxPackageSize:  2 * 1024 * 1024 * 1024, // 2GB
					CheckChecksums:  true,
					BlockSuspicious: false,
				},
				Grype: GrypeConfig{
					Enabled:          false,
					Timeout:          5 * time.Minute,
					DBUpdateInterval: 6 * time.Hour,
				},
				Govulncheck: GovulncheckConfig{
					Enabled: false,
					Timeout: 5 * time.Minute,
				},
				NpmAudit: NpmAuditConfig{
					Enabled: false,
					Timeout: 2 * time.Minute,
				},
				PipAudit: PipAuditConfig{
					Enabled: false,
					Timeout: 2 * time.Minute,
				},
				GHSA: GHSAConfig{
					Enabled: false,
					Timeout: 30 * time.Second,
					Token:   "",
				},
			},
		},
		Auth: AuthConfig{
			Enabled:       true,
			KeyExpiration: 0, // Never expire
			BcryptCost:    10,
			AuditLog:      true,
		},
		Network: NetworkConfig{
			ConnectTimeout:  10 * time.Second,
			ReadTimeout:     5 * time.Minute,
			WriteTimeout:    5 * time.Minute,
			MaxIdleConns:    100,
			MaxConnsPerHost: 10,
			RateLimit: RateLimitConfig{
				PerAPIKey: 1000,
				PerIP:     100,
				BurstSize: 50,
			},
			CircuitBreaker: CircuitBreakerConfig{
				Threshold:     5,
				Timeout:       30 * time.Second,
				ResetInterval: 60 * time.Second,
			},
			Retry: RetryConfig{
				MaxAttempts:    3,
				InitialBackoff: 1 * time.Second,
				MaxBackoff:     30 * time.Second,
			},
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		Prewarming: PrewarmingConfig{
			Enabled:       false,
			Interval:      1 * time.Hour,
			MaxConcurrent: 5,
			TopPackages:   100,
		},
		Metrics: MetricsConfig{
			RequireAuth: false,
		},
		Handlers: HandlersConfig{
			Go: GoHandlerConfig{
				Enabled:         true,
				UpstreamProxy:   "https://proxy.golang.org",
				ChecksumDB:      "https://sum.golang.org",
				VerifyChecksums: true,
			},
			NPM: NPMHandlerConfig{
				Enabled:          true,
				UpstreamRegistry: "https://registry.npmjs.org",
			},
			PyPI: PyPIHandlerConfig{
				Enabled:      true,
				UpstreamURL:  "https://pypi.org",
				SimpleAPIURL: "https://pypi.org/simple",
			},
		},
	}
}

// Validate validates the configuration
func (c *Config) Validate() error {
	// Validate server
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return fmt.Errorf("server.port must be between 1 and 65535, got %d", c.Server.Port)
	}

	// Validate storage backend
	validStorageBackends := map[string]bool{"filesystem": true, "s3": true, "smb": true, "nfs": true}
	if !validStorageBackends[c.Storage.Backend] {
		return fmt.Errorf("storage.backend must be one of: filesystem, s3, smb, nfs; got %s", c.Storage.Backend)
	}

	// Validate metadata backend
	validMetadataBackends := map[string]bool{
		"sqlite":     true,
		"postgresql": true,
		"postgres":   true,
		"mysql":      true,
		"mariadb":    true,
		"file":       true,
	}
	if !validMetadataBackends[c.Metadata.Backend] {
		return fmt.Errorf("metadata.backend must be one of: sqlite, postgresql, mysql, file; got %s", c.Metadata.Backend)
	}

	// Validate cache
	if c.Server.ReadBufferSize < 0 {
		return fmt.Errorf("server.read_buffer_size cannot be negative")
	}
	if c.Cache.DefaultTTL < 0 {
		return fmt.Errorf("cache.default_ttl cannot be negative")
	}
	if c.Cache.IdleTTL < 0 {
		return fmt.Errorf("cache.idle_ttl cannot be negative")
	}
	for key, ttl := range c.Cache.TTLOverrides {
		if _, ok := ttlOverrideRegistries[key]; !ok {
			return fmt.Errorf("cache.ttl_overrides: unknown registry %q (want npm, pypi or go)", key)
		}
		if ttl <= 0 {
			return fmt.Errorf("cache.ttl_overrides.%s must be positive, got %s", key, ttl)
		}
	}
	if c.Cache.DeletedRetention < 0 {
		return fmt.Errorf("cache.deleted_retention cannot be negative")
	}
	if c.Cache.MaxSizeBytes < 0 {
		return fmt.Errorf("cache.max_size_bytes cannot be negative")
	}

	// Validate security
	validSeverities := map[string]bool{"none": true, "low": true, "medium": true, "high": true, "critical": true}
	if !validSeverities[c.Security.BlockOnSeverity] {
		return fmt.Errorf("security.block_on_severity must be one of: none, low, medium, high, critical; got %s", c.Security.BlockOnSeverity)
	}

	// Validate logging level
	validLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
	if !validLevels[c.Logging.Level] {
		return fmt.Errorf("logging.level must be one of: debug, info, warn, error; got %s", c.Logging.Level)
	}

	// Validate logging format
	validFormats := map[string]bool{"json": true, "pretty": true}
	if !validFormats[c.Logging.Format] {
		return fmt.Errorf("logging.format must be one of: json, pretty; got %s", c.Logging.Format)
	}

	// Validate auth
	if c.Auth.BcryptCost < 4 || c.Auth.BcryptCost > 31 {
		return fmt.Errorf("auth.bcrypt_cost must be between 4 and 31, got %d", c.Auth.BcryptCost)
	}

	return nil
}
