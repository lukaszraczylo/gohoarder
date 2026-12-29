package smb

import (
	"testing"

	"github.com/stretchr/testify/suite"
)

type SMBStorageTestSuite struct {
	suite.Suite
}

func TestSMBStorageTestSuite(t *testing.T) {
	suite.Run(t, new(SMBStorageTestSuite))
}

func (s *SMBStorageTestSuite) TestNewSMBStorage() {
	tests := []struct {
		name        string
		errorMsg    string
		config      Config
		expectError bool
	}{
		{
			name: "valid config",
			config: Config{
				Host:         "fileserver.example.com",
				Port:         445,
				Share:        "gohoarder",
				Path:         "packages",
				Username:     "testuser",
				Password:     "testpass",
				Domain:       "CORP",
				MaxSizeBytes: 1024 * 1024,
				PoolSize:     5,
			},
			expectError: false,
		},
		{
			name: "missing host",
			config: Config{
				Share:    "gohoarder",
				Username: "testuser",
				Password: "testpass",
			},
			expectError: true,
			errorMsg:    "host is required",
		},
		{
			name: "missing share",
			config: Config{
				Host:     "fileserver.example.com",
				Username: "testuser",
				Password: "testpass",
			},
			expectError: true,
			errorMsg:    "share is required",
		},
		{
			name: "default port",
			config: Config{
				Host:     "fileserver.example.com",
				Share:    "gohoarder",
				Username: "testuser",
				Password: "testpass",
			},
			expectError: false,
		},
		{
			name: "default pool size",
			config: Config{
				Host:     "fileserver.example.com",
				Share:    "gohoarder",
				Username: "testuser",
				Password: "testpass",
			},
			expectError: false,
		},
	}

	for _, tt := range tests {
		s.Run(tt.name, func() {
			storage, err := New(tt.config)

			if tt.expectError {
				s.Error(err)
				if tt.errorMsg != "" {
					s.Contains(err.Error(), tt.errorMsg)
				}
				s.Nil(storage)
			} else {
				// New only logs connection failures, so a valid config succeeds without a server.
				s.NoError(err)
				s.NotNil(storage)
			}
		})
	}
}

func (s *SMBStorageTestSuite) TestKeyToPath() {
	tests := []struct {
		name        string
		basePath    string
		key         string
		expectedWin string
	}{
		{
			name:        "simple key with base path",
			basePath:    "packages",
			key:         "test/file.txt",
			expectedWin: "packages\\test\\file.txt",
		},
		{
			name:        "simple key without base path",
			basePath:    "",
			key:         "test/file.txt",
			expectedWin: "test\\file.txt",
		},
		{
			name:        "nested key",
			basePath:    "cache",
			key:         "deep/nested/path/file.txt",
			expectedWin: "cache\\deep\\nested\\path\\file.txt",
		},
		{
			name:        "key with backslashes",
			basePath:    "packages",
			key:         "test\\file.txt",
			expectedWin: "packages\\test\\file.txt",
		},
	}

	for _, tt := range tests {
		s.Run(tt.name, func() {
			storage := &SMBStorage{
				config: Config{
					Path: tt.basePath,
				},
			}

			result, err := storage.keyToPath(tt.key)
			s.NoError(err)
			s.Equal(tt.expectedWin, result)
		})
	}
}

func (s *SMBStorageTestSuite) TestPathToKey() {
	tests := []struct {
		name     string
		basePath string
		path     string
		expected string
	}{
		{
			name:     "windows path with base path",
			basePath: "packages",
			path:     "packages\\test\\file.txt",
			expected: "test/file.txt",
		},
		{
			name:     "windows path without base path",
			basePath: "",
			path:     "test\\file.txt",
			expected: "test/file.txt",
		},
		{
			name:     "nested windows path",
			basePath: "cache",
			path:     "cache\\deep\\nested\\path\\file.txt",
			expected: "deep/nested/path/file.txt",
		},
	}

	for _, tt := range tests {
		s.Run(tt.name, func() {
			storage := &SMBStorage{
				config: Config{
					Path: tt.basePath,
				},
			}

			result := storage.pathToKey(tt.path)
			s.Equal(tt.expected, result)
		})
	}
}

func (s *SMBStorageTestSuite) TestConfigDefaults() {
	storage, err := New(Config{
		Host:     "fileserver.example.com",
		Share:    "gohoarder",
		Username: "testuser",
		Password: "testpass",
	})
	s.Require().NoError(err)
	s.Equal(5, storage.poolSize)
	s.Equal(445, storage.config.Port)
}

func (s *SMBStorageTestSuite) TestPathNormalization() {
	tests := []struct {
		name         string
		inputPath    string
		expectedPath string
	}{
		{
			name:         "path with trailing slash",
			inputPath:    "packages/",
			expectedPath: "packages",
		},
		{
			name:         "path with trailing backslash",
			inputPath:    "packages\\",
			expectedPath: "packages",
		},
		{
			name:         "path without trailing slash",
			inputPath:    "packages",
			expectedPath: "packages",
		},
		{
			name:         "empty path",
			inputPath:    "",
			expectedPath: "",
		},
		{
			name:         "nested path with trailing slash",
			inputPath:    "cache/packages/",
			expectedPath: "cache/packages",
		},
	}

	for _, tt := range tests {
		s.Run(tt.name, func() {
			config := Config{
				Host:     "fileserver.example.com",
				Share:    "gohoarder",
				Path:     tt.inputPath,
				Username: "testuser",
				Password: "testpass",
			}

			storage, err := New(config)
			s.Require().NoError(err)
			s.Equal(tt.expectedPath, storage.config.Path)
		})
	}
}

func (s *SMBStorageTestSuite) TestClose() {
	storage, err := New(Config{
		Host:     "fileserver.example.com",
		Share:    "gohoarder",
		Username: "testuser",
		Password: "testpass",
	})
	s.Require().NoError(err)
	s.NoError(storage.Close())
}

func (s *SMBStorageTestSuite) TestConnectionPoolChannel() {
	config := Config{
		Host:     "fileserver.example.com",
		Share:    "gohoarder",
		Username: "testuser",
		Password: "testpass",
		PoolSize: 10,
	}

	storage, err := New(config)
	s.Require().NoError(err)
	s.Equal(10, cap(storage.connPool))
}
