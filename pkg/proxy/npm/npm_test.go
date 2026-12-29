package npm

import (
	"net/http"
	"testing"
)

// npm leaves the scope out of the tarball file name.
func TestTarballRequestsTheUpstreamFile(t *testing.T) {
	for _, path := range []string{
		"/express/-/express-4.18.2.tgz",
		"/@types/node/-/node-20.0.0.tgz",
		"/@babel/preset-env/-/preset-env-7.22.0.tgz",
	} {
		t.Run(path, func(t *testing.T) {
			asked := ""
			h := newUpstreamHandler(t, nil, func(w http.ResponseWriter, r *http.Request) {
				asked = r.URL.Path
				_, _ = w.Write([]byte("tarball"))
			})
			if got := serve(h, path); got != http.StatusOK || asked != path {
				t.Errorf("status = %d, upstream path = %q, want %q", got, asked, path)
			}
		})
	}
}

func TestExtractTarballInfo_Scoped(t *testing.T) {
	tests := []struct {
		path        string
		wantPackage string
		wantVersion string
	}{
		{"/@types/node/-/node-20.0.0.tgz", "@types/node", "20.0.0"},
		{"/@babel/preset-env/-/preset-env-7.22.0.tgz", "@babel/preset-env", "7.22.0"},
		{"/express/-/express-4.18.2.tgz", "express", "4.18.2"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			gotPkg, gotVer := extractTarballInfo(tt.path)
			if gotPkg != tt.wantPackage || gotVer != tt.wantVersion {
				t.Errorf("extractTarballInfo(%q) = (%q,%q), want (%q,%q)",
					tt.path, gotPkg, gotVer, tt.wantPackage, tt.wantVersion)
			}
		})
	}
}

func TestCanonicalPath(t *testing.T) {
	tests := []struct{ in, want string }{
		{"/npm/@types%2fnode", "/npm/@types/node"},
		{"/npm/@types%2Fnode", "/npm/@types/node"},
		{"/npm/@types%2fnode/-/node-1.0.0.tgz", "/npm/@types/node/-/node-1.0.0.tgz"},
		{"/npm/@types/node", "/npm/@types/node"},
		{"/npm/express", "/npm/express"},
		{"/npm/express/-/express-4.0.0.tgz", "/npm/express/-/express-4.0.0.tgz"},
		{"/npm/@a%2f..%2fb", "/npm/@a/..%2fb"},
		{"/go/@a%2fb", "/go/@a%2fb"},
	}
	for _, tt := range tests {
		if got := CanonicalPath(tt.in); got != tt.want {
			t.Errorf("CanonicalPath(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestVersionFromMetadataPath(t *testing.T) {
	tests := []struct{ path, packageName, want string }{
		{"/@pnpm/exe.linux-x64", "@pnpm/exe.linux-x64", ""},
		{"/@pnpm/exe.linux-x64/12.31.0", "@pnpm/exe.linux-x64", "12.31.0"},
		{"/express", "express", ""},
		{"/express/4.18.2", "express", "4.18.2"},
		{"/@types/node", "@types/node", ""},
		{"/@types/node/20.0.0", "@types/node", "20.0.0"},
	}
	for _, tt := range tests {
		if got := versionFromMetadataPath(tt.path, tt.packageName); got != tt.want {
			t.Errorf("versionFromMetadataPath(%q, %q) = %q, want %q", tt.path, tt.packageName, got, tt.want)
		}
	}
}
