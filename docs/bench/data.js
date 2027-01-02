window.BENCHMARK_DATA = {
  "lastUpdate": 1798860928250,
  "repoUrl": "https://github.com/lukaszraczylo/gohoarder",
  "entries": {
    "Benchmark": [
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "cbfb16aebd2e1b34e3ef50faf241ae4123ffab20",
          "message": "chore(deps): bump the go_modules group across 1 directory with 3 updates (#129)\n\nBumps the go_modules group with 3 updates in the / directory: [github.com/moby/go-archive](https://github.com/moby/go-archive), [go.opentelemetry.io/otel](https://github.com/open-telemetry/opentelemetry-go) and [google.golang.org/grpc](https://github.com/grpc/grpc-go).\n\n\nUpdates `github.com/moby/go-archive` from 0.2.0 to 0.3.0\n- [Release notes](https://github.com/moby/go-archive/releases)\n- [Changelog](https://github.com/moby/go-archive/blob/main/changes_test.go)\n- [Commits](https://github.com/moby/go-archive/compare/v0.2.0...v0.3.0)\n\nUpdates `go.opentelemetry.io/otel` from 1.39.0 to 1.41.0\n- [Release notes](https://github.com/open-telemetry/opentelemetry-go/releases)\n- [Changelog](https://github.com/open-telemetry/opentelemetry-go/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/open-telemetry/opentelemetry-go/compare/v1.39.0...v1.41.0)\n\nUpdates `google.golang.org/grpc` from 1.79.3 to 1.83.2\n- [Release notes](https://github.com/grpc/grpc-go/releases)\n- [Commits](https://github.com/grpc/grpc-go/compare/v1.79.3...v1.83.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/moby/go-archive\n  dependency-version: 0.3.0\n  dependency-type: indirect\n- dependency-name: go.opentelemetry.io/otel\n  dependency-version: 1.41.0\n  dependency-type: indirect\n- dependency-name: google.golang.org/grpc\n  dependency-version: 1.83.1\n  dependency-type: indirect\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-02T13:14:41+01:00",
          "tree_id": "7712f68dbd6b65447325222af7f91b5fcdbee167",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/cbfb16aebd2e1b34e3ef50faf241ae4123ffab20"
        },
        "date": 1790944388150,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 404.5,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2842394 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 404.5,
            "unit": "ns/op",
            "extra": "2842394 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2842394 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2842394 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 387,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3109815 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 387,
            "unit": "ns/op",
            "extra": "3109815 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3109815 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3109815 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3178,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3178,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3211,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3211,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 116213,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 116213,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9597,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "123232 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9597,
            "unit": "ns/op",
            "extra": "123232 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "123232 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "123232 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.73,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17315691 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.73,
            "unit": "ns/op",
            "extra": "17315691 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17315691 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17315691 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 336.7,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3606226 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 336.7,
            "unit": "ns/op",
            "extra": "3606226 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3606226 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3606226 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "distinct": true,
          "id": "1ebb4cfd95f4baccc36d86b30309cc2fc242f54b",
          "message": "fix(smb): use the cloudsoda go-smb2 fork\n\nhirochachacha/go-smb2 has no fix for GO-2026-5051, an out-of-bounds read in ReadDir that govulncheck reports as called from walkPath. The cloudsoda fork carries the fix. Dialer.DialConn replaces Dial.",
          "timestamp": "2026-10-02T13:24:13+01:00",
          "tree_id": "2fbc478f6e040c5e95ad3d3d73221be7e2b3a7b7",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/1ebb4cfd95f4baccc36d86b30309cc2fc242f54b"
        },
        "date": 1790945358042,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 395.8,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2961777 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 395.8,
            "unit": "ns/op",
            "extra": "2961777 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2961777 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2961777 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 386.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3114840 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 386.9,
            "unit": "ns/op",
            "extra": "3114840 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3114840 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3114840 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3125,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3125,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3121,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3121,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 118012,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 118012,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9916,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "103128 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9916,
            "unit": "ns/op",
            "extra": "103128 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "103128 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "103128 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.21,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17252356 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.21,
            "unit": "ns/op",
            "extra": "17252356 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17252356 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17252356 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 331.9,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3627207 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 331.9,
            "unit": "ns/op",
            "extra": "3627207 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3627207 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3627207 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "d57a21817b53967c434fb0a86aa7565d6f7024f8",
          "message": "chore(deps): bump go.opentelemetry.io/otel/sdk (#149)\n\nBumps the go_modules group with 1 update in the / directory: [go.opentelemetry.io/otel/sdk](https://github.com/open-telemetry/opentelemetry-go).\n\n\nUpdates `go.opentelemetry.io/otel/sdk` from 1.44.0 to 1.45.0\n- [Release notes](https://github.com/open-telemetry/opentelemetry-go/releases)\n- [Changelog](https://github.com/open-telemetry/opentelemetry-go/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/open-telemetry/opentelemetry-go/compare/v1.44.0...v1.45.0)\n\n---\nupdated-dependencies:\n- dependency-name: go.opentelemetry.io/otel/sdk\n  dependency-version: 1.45.0\n  dependency-type: indirect\n  dependency-group: go_modules\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-02T13:56:19+01:00",
          "tree_id": "db342f6e33e98422cac734f9ff9a343e1d4a45f7",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/d57a21817b53967c434fb0a86aa7565d6f7024f8"
        },
        "date": 1790946747384,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 403.5,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3013425 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 403.5,
            "unit": "ns/op",
            "extra": "3013425 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3013425 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3013425 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 388.5,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3096141 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 388.5,
            "unit": "ns/op",
            "extra": "3096141 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3096141 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3096141 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3137,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3137,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3123,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3123,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 119712,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "8368 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 119712,
            "unit": "ns/op",
            "extra": "8368 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "8368 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "8368 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9660,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "119262 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9660,
            "unit": "ns/op",
            "extra": "119262 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "119262 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "119262 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.33,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17470623 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.33,
            "unit": "ns/op",
            "extra": "17470623 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17470623 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17470623 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 332.2,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3568623 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 332.2,
            "unit": "ns/op",
            "extra": "3568623 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3568623 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3568623 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8fae680cbef27200feb07c48aa490784e3991b7c",
          "message": "Update go.mod and go.sum (#151)",
          "timestamp": "2026-10-03T04:29:22+01:00",
          "tree_id": "d66b07228e70c696e964a42c753da1ee2155d4ed",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/8fae680cbef27200feb07c48aa490784e3991b7c"
        },
        "date": 1790999402445,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 425.1,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3147424 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 425.1,
            "unit": "ns/op",
            "extra": "3147424 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3147424 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3147424 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 386.3,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3112704 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 386.3,
            "unit": "ns/op",
            "extra": "3112704 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3112704 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3112704 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3137,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3137,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3131,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3131,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 120150,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 120150,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9616,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "121312 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9616,
            "unit": "ns/op",
            "extra": "121312 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "121312 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "121312 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.62,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17309772 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.62,
            "unit": "ns/op",
            "extra": "17309772 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17309772 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17309772 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 330.5,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3748426 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 330.5,
            "unit": "ns/op",
            "extra": "3748426 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3748426 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3748426 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "436633bc683beba96de6033cc69e34a4ce2f74af",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-03T16:12:39Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/436633bc683beba96de6033cc69e34a4ce2f74af"
        },
        "date": 1791045064112,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 419.3,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3014545 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 419.3,
            "unit": "ns/op",
            "extra": "3014545 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3014545 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3014545 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 386.3,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3111710 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 386.3,
            "unit": "ns/op",
            "extra": "3111710 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3111710 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3111710 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3131,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3131,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3122,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3122,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 119776,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 119776,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9915,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "118580 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9915,
            "unit": "ns/op",
            "extra": "118580 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "118580 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "118580 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.73,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17437333 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.73,
            "unit": "ns/op",
            "extra": "17437333 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17437333 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17437333 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 332.8,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3636588 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 332.8,
            "unit": "ns/op",
            "extra": "3636588 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3636588 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3636588 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "cc7d822a0a0df350f2246f7b1d90258ec97378cb",
          "message": "chore(deps): update dependency postcss-selector-parser@<6.1.4 to v7\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-03T16:50:54Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/cc7d822a0a0df350f2246f7b1d90258ec97378cb"
        },
        "date": 1791047449086,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 399.1,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3012982 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 399.1,
            "unit": "ns/op",
            "extra": "3012982 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3012982 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3012982 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 386.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3105124 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 386.9,
            "unit": "ns/op",
            "extra": "3105124 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3105124 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3105124 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3126,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3126,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3173,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3173,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 117723,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 117723,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9662,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "119746 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9662,
            "unit": "ns/op",
            "extra": "119746 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "119746 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "119746 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.98,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17435043 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.98,
            "unit": "ns/op",
            "extra": "17435043 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17435043 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17435043 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 333,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3621477 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 333,
            "unit": "ns/op",
            "extra": "3621477 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3621477 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3621477 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "80928c6e218d9adfbd9602a470c9b9d36f943791",
          "message": "chore(deps): update dependency @vueuse/core to v15\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-03T17:19:50Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/80928c6e218d9adfbd9602a470c9b9d36f943791"
        },
        "date": 1791049045157,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 409.6,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2706691 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 409.6,
            "unit": "ns/op",
            "extra": "2706691 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2706691 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2706691 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 385.5,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3110076 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 385.5,
            "unit": "ns/op",
            "extra": "3110076 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3110076 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3110076 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3189,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3189,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3122,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3122,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 117042,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 117042,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9649,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "121446 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9649,
            "unit": "ns/op",
            "extra": "121446 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "121446 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "121446 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 70.94,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17113726 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 70.94,
            "unit": "ns/op",
            "extra": "17113726 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17113726 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17113726 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 340.3,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3642903 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 340.3,
            "unit": "ns/op",
            "extra": "3642903 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3642903 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3642903 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "distinct": true,
          "id": "f72b4817208b5c45ce23808eadfb688fb0937779",
          "message": "chore(deps): migrate fiber from v2 to v3\n\nThe automated update changed only go.mod, so the build failed on the old v2 imports. This commit moves the code to the v3 API.\n\nThe commit replaces BodyParser with Bind().Body, Static with the static middleware, and ListenTLS with ListenConfig. It also updates the tests for TestConfig.\n\nFixes #179",
          "timestamp": "2026-10-04T00:50:37+01:00",
          "tree_id": "9d19fab57afad3950036bd78586b5abe7d7edb31",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/f72b4817208b5c45ce23808eadfb688fb0937779"
        },
        "date": 1791072475152,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 399.7,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2988795 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 399.7,
            "unit": "ns/op",
            "extra": "2988795 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2988795 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2988795 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 385.1,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3040008 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 385.1,
            "unit": "ns/op",
            "extra": "3040008 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3040008 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3040008 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3138,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3138,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3121,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3121,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 119135,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 119135,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9719,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "118134 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9719,
            "unit": "ns/op",
            "extra": "118134 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "118134 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "118134 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.37,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17309488 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.37,
            "unit": "ns/op",
            "extra": "17309488 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17309488 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17309488 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 341.1,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3647871 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 341.1,
            "unit": "ns/op",
            "extra": "3647871 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3647871 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3647871 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "08552d896838d66aaa3e9c0705bc5b71b04554ef",
          "message": "chore(deps): update dependency vite to v8\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-04T04:39:10Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/08552d896838d66aaa3e9c0705bc5b71b04554ef"
        },
        "date": 1791089904443,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 378.9,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3215650 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 378.9,
            "unit": "ns/op",
            "extra": "3215650 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3215650 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3215650 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 351.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3407026 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 351.8,
            "unit": "ns/op",
            "extra": "3407026 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3407026 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3407026 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.289,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.289,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2887,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2887,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 57756,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "20629 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 57756,
            "unit": "ns/op",
            "extra": "20629 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "20629 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "20629 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 5540,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "199743 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 5540,
            "unit": "ns/op",
            "extra": "199743 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "199743 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "199743 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 65.98,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "18237118 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 65.98,
            "unit": "ns/op",
            "extra": "18237118 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "18237118 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "18237118 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 322.6,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3705891 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 322.6,
            "unit": "ns/op",
            "extra": "3705891 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3705891 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3705891 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "37874387e72ed058c639c40a21fc9be1c7595ac4",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-04T10:34:08Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/37874387e72ed058c639c40a21fc9be1c7595ac4"
        },
        "date": 1791111100820,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 412.5,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3060661 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 412.5,
            "unit": "ns/op",
            "extra": "3060661 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3060661 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3060661 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 385.1,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3017434 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 385.1,
            "unit": "ns/op",
            "extra": "3017434 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3017434 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3017434 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3123,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3123,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3115,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3115,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 118203,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 118203,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9727,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "119890 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9727,
            "unit": "ns/op",
            "extra": "119890 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "119890 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "119890 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 72.1,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "15819475 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 72.1,
            "unit": "ns/op",
            "extra": "15819475 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "15819475 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "15819475 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 330.3,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3639728 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 330.3,
            "unit": "ns/op",
            "extra": "3639728 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3639728 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3639728 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo",
            "email": "lukasz@raczylo.com"
          },
          "committer": {
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo",
            "email": "lukasz@raczylo.com"
          },
          "id": "5a2c25d0e659b146d39917cd637c3bdde059eae9",
          "message": "ci(release): do not fail the release on benchmark noise\n\nBenchmarkFilesystemPut measures disk writes on a shared runner and varied by\na factor of two between runs. Between the two compared commits only go.mod\nand go.sum changed. The benchmark action still comments on an alert and\nwrites the summary, but it no longer fails the workflow.",
          "timestamp": "2026-10-04T11:00:51Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/5a2c25d0e659b146d39917cd637c3bdde059eae9"
        },
        "date": 1791111763432,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 429.6,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2827558 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 429.6,
            "unit": "ns/op",
            "extra": "2827558 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2827558 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2827558 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 387.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3090543 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 387.9,
            "unit": "ns/op",
            "extra": "3090543 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3090543 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3090543 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3137,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3137,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3129,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3129,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 121078,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 121078,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9876,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "120204 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9876,
            "unit": "ns/op",
            "extra": "120204 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "120204 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "120204 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.89,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17431470 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.89,
            "unit": "ns/op",
            "extra": "17431470 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17431470 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17431470 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 343.8,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3531524 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 343.8,
            "unit": "ns/op",
            "extra": "3531524 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3531524 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3531524 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "34340895a39ebc04af8f7fdc0600ee8888005722",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-05T03:43:27Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/34340895a39ebc04af8f7fdc0600ee8888005722"
        },
        "date": 1791172932542,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 402.2,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3121742 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 402.2,
            "unit": "ns/op",
            "extra": "3121742 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3121742 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3121742 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 386.5,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3119017 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 386.5,
            "unit": "ns/op",
            "extra": "3119017 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3119017 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3119017 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3114,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3114,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3128,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3128,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 117815,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 117815,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9603,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "123408 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9603,
            "unit": "ns/op",
            "extra": "123408 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "123408 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "123408 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.29,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17463625 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.29,
            "unit": "ns/op",
            "extra": "17463625 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17463625 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17463625 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 330.9,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3635053 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 330.9,
            "unit": "ns/op",
            "extra": "3635053 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3635053 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3635053 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2e7a3263a53ae2df2e47655ecf5db0ffc401976d",
          "message": "chore(deps): update module github.com/molecule-man/go-brrr to v1.2.0\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-06T03:25:33Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/2e7a3263a53ae2df2e47655ecf5db0ffc401976d"
        },
        "date": 1791258110242,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 441.5,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2862735 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 441.5,
            "unit": "ns/op",
            "extra": "2862735 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2862735 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2862735 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 485.1,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "2475855 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 485.1,
            "unit": "ns/op",
            "extra": "2475855 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "2475855 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "2475855 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3533,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3533,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3531,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3531,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 114961,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 114961,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11776,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "95655 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11776,
            "unit": "ns/op",
            "extra": "95655 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "95655 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "95655 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 66.55,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17995705 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 66.55,
            "unit": "ns/op",
            "extra": "17995705 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17995705 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17995705 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 313.9,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3780820 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 313.9,
            "unit": "ns/op",
            "extra": "3780820 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3780820 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3780820 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "c58e4f23ff9c1419afd972336e5b64ac6e7b7bb4",
          "message": "chore(deps): update dependency jsdom to v30.1.2\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-07T03:30:53Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/c58e4f23ff9c1419afd972336e5b64ac6e7b7bb4"
        },
        "date": 1791344874876,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 401.2,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3048723 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 401.2,
            "unit": "ns/op",
            "extra": "3048723 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3048723 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3048723 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 386.5,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3102745 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 386.5,
            "unit": "ns/op",
            "extra": "3102745 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3102745 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3102745 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3124,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3124,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3162,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3162,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 117568,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 117568,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9695,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "121549 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9695,
            "unit": "ns/op",
            "extra": "121549 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "121549 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "121549 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.99,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17275732 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.99,
            "unit": "ns/op",
            "extra": "17275732 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17275732 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17275732 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 328.4,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3658196 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 328.4,
            "unit": "ns/op",
            "extra": "3658196 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3658196 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3658196 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e1715cdc7a7c411e9fe1ddd05c7d5be0f1957e89",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-08T03:40:38Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/e1715cdc7a7c411e9fe1ddd05c7d5be0f1957e89"
        },
        "date": 1791431878187,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 237,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "5411484 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 237,
            "unit": "ns/op",
            "extra": "5411484 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "5411484 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "5411484 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 269.1,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4408419 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 269.1,
            "unit": "ns/op",
            "extra": "4408419 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4408419 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4408419 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2278,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2278,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2254,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2254,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 81178,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "15034 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 81178,
            "unit": "ns/op",
            "extra": "15034 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "15034 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "15034 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 6893,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "157600 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 6893,
            "unit": "ns/op",
            "extra": "157600 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "157600 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "157600 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 66.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17969398 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 66.8,
            "unit": "ns/op",
            "extra": "17969398 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17969398 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17969398 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 175.5,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "6786436 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 175.5,
            "unit": "ns/op",
            "extra": "6786436 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "6786436 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "6786436 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "9c2da8fe7a40fc5d4b5d7dcdd777d4994fc33f5e",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-09T03:26:31Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/9c2da8fe7a40fc5d4b5d7dcdd777d4994fc33f5e"
        },
        "date": 1791517465917,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 331.9,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3762033 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 331.9,
            "unit": "ns/op",
            "extra": "3762033 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3762033 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3762033 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 375.3,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3193012 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 375.3,
            "unit": "ns/op",
            "extra": "3193012 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3193012 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3193012 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.274,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.274,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2734,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2734,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 90125,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "13108 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 90125,
            "unit": "ns/op",
            "extra": "13108 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "13108 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "13108 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9538,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "130611 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9538,
            "unit": "ns/op",
            "extra": "130611 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "130611 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "130611 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 51.82,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "22980742 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 51.82,
            "unit": "ns/op",
            "extra": "22980742 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "22980742 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "22980742 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 250.9,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4853554 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 250.9,
            "unit": "ns/op",
            "extra": "4853554 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4853554 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4853554 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "1bb258ef59a359b950c7e234792ea0dbc3ffda9d",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-10T03:39:05Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/1bb258ef59a359b950c7e234792ea0dbc3ffda9d"
        },
        "date": 1791604476984,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 221.6,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "5581509 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 221.6,
            "unit": "ns/op",
            "extra": "5581509 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "5581509 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "5581509 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 271.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4348753 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 271.9,
            "unit": "ns/op",
            "extra": "4348753 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4348753 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4348753 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2271,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2271,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2229,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2229,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 81619,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "14527 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 81619,
            "unit": "ns/op",
            "extra": "14527 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "14527 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "14527 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 7182,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "164486 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 7182,
            "unit": "ns/op",
            "extra": "164486 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "164486 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "164486 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 67.54,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "16633038 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 67.54,
            "unit": "ns/op",
            "extra": "16633038 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "16633038 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "16633038 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 173,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "6892680 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 173,
            "unit": "ns/op",
            "extra": "6892680 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "6892680 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "6892680 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "616abc8701c053851a3e71c0826da9bdfb3b651f",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-11T03:34:12Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/616abc8701c053851a3e71c0826da9bdfb3b651f"
        },
        "date": 1791690490721,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 347.8,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3524167 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 347.8,
            "unit": "ns/op",
            "extra": "3524167 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3524167 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3524167 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 212.2,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "5358204 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 212.2,
            "unit": "ns/op",
            "extra": "5358204 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "5358204 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "5358204 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.1306,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.1306,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.123,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.123,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 43989,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "29910 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 43989,
            "unit": "ns/op",
            "extra": "29910 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "29910 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "29910 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 3877,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "272264 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 3877,
            "unit": "ns/op",
            "extra": "272264 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "272264 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "272264 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 49.72,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "24058905 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 49.72,
            "unit": "ns/op",
            "extra": "24058905 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "24058905 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "24058905 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 219.3,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5433780 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 219.3,
            "unit": "ns/op",
            "extra": "5433780 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5433780 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5433780 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "1a7f45c6f5bc7a48abfe216da8462c5658e48e2f",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-12T03:49:41Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/1a7f45c6f5bc7a48abfe216da8462c5658e48e2f"
        },
        "date": 1791778004486,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 324.9,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3927226 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 324.9,
            "unit": "ns/op",
            "extra": "3927226 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3927226 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3927226 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 374.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3195745 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 374.8,
            "unit": "ns/op",
            "extra": "3195745 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3195745 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3195745 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2735,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2735,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2737,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2737,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 89105,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "13333 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 89105,
            "unit": "ns/op",
            "extra": "13333 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "13333 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "13333 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9444,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "122761 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9444,
            "unit": "ns/op",
            "extra": "122761 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "122761 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "122761 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 51.71,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "23135289 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 51.71,
            "unit": "ns/op",
            "extra": "23135289 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "23135289 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "23135289 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 250.8,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4837147 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 250.8,
            "unit": "ns/op",
            "extra": "4837147 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4837147 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4837147 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "0b6104d01f58dbcc56c3472287694bf53d925281",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-13T03:28:02Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/0b6104d01f58dbcc56c3472287694bf53d925281"
        },
        "date": 1791863068737,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 357.4,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3471038 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 357.4,
            "unit": "ns/op",
            "extra": "3471038 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3471038 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3471038 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 410.5,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "2926452 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 410.5,
            "unit": "ns/op",
            "extra": "2926452 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "2926452 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "2926452 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.302,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.302,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3045,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3045,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 100192,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 100192,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 10354,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "115917 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 10354,
            "unit": "ns/op",
            "extra": "115917 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "115917 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "115917 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 56.77,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "20379424 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 56.77,
            "unit": "ns/op",
            "extra": "20379424 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "20379424 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "20379424 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 269.6,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4449158 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 269.6,
            "unit": "ns/op",
            "extra": "4449158 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4449158 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4449158 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "93d78c141dbd9547022550e90b084a95f7e24d10",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-14T03:22:51Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/93d78c141dbd9547022550e90b084a95f7e24d10"
        },
        "date": 1791949166863,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 407.5,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2889070 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 407.5,
            "unit": "ns/op",
            "extra": "2889070 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2889070 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2889070 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 391.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3009769 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 391.9,
            "unit": "ns/op",
            "extra": "3009769 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3009769 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3009769 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3141,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3141,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3138,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3138,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 118344,
            "unit": "ns/op\t    2516 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 118344,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2516,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9839,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "113610 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9839,
            "unit": "ns/op",
            "extra": "113610 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "113610 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "113610 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.89,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17330667 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.89,
            "unit": "ns/op",
            "extra": "17330667 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17330667 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17330667 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 345.8,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3422072 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 345.8,
            "unit": "ns/op",
            "extra": "3422072 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3422072 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3422072 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e5026bc422797f115c2522cc0f6495ff124396d4",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-15T03:29:33Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/e5026bc422797f115c2522cc0f6495ff124396d4"
        },
        "date": 1792036101057,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 355.5,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3680266 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 355.5,
            "unit": "ns/op",
            "extra": "3680266 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3680266 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3680266 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 378.4,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3189316 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 378.4,
            "unit": "ns/op",
            "extra": "3189316 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3189316 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3189316 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.273,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.273,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2732,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2732,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 88485,
            "unit": "ns/op\t    2514 B/op\t      36 allocs/op",
            "extra": "13597 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 88485,
            "unit": "ns/op",
            "extra": "13597 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "13597 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "13597 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9332,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "133126 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9332,
            "unit": "ns/op",
            "extra": "133126 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "133126 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "133126 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 51.68,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "23033845 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 51.68,
            "unit": "ns/op",
            "extra": "23033845 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "23033845 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "23033845 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 253.2,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4927254 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 253.2,
            "unit": "ns/op",
            "extra": "4927254 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4927254 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4927254 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "afb61661abec4dfe119580e09fbfef671a9bea3b",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-16T03:28:43Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/afb61661abec4dfe119580e09fbfef671a9bea3b"
        },
        "date": 1792122443797,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 351.9,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3621982 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 351.9,
            "unit": "ns/op",
            "extra": "3621982 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3621982 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3621982 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 375.4,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3195121 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 375.4,
            "unit": "ns/op",
            "extra": "3195121 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3195121 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3195121 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2749,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2749,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2744,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2744,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 89923,
            "unit": "ns/op\t    2514 B/op\t      36 allocs/op",
            "extra": "13185 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 89923,
            "unit": "ns/op",
            "extra": "13185 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "13185 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "13185 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9202,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "131617 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9202,
            "unit": "ns/op",
            "extra": "131617 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "131617 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "131617 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 51.74,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "23170495 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 51.74,
            "unit": "ns/op",
            "extra": "23170495 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "23170495 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "23170495 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 248.6,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4838581 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 248.6,
            "unit": "ns/op",
            "extra": "4838581 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4838581 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4838581 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "1c70a4f643bbe25d2da40c68d2185e674c3236f0",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-17T03:31:13Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/1c70a4f643bbe25d2da40c68d2185e674c3236f0"
        },
        "date": 1792208890215,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 412.8,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2866323 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 412.8,
            "unit": "ns/op",
            "extra": "2866323 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2866323 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2866323 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 385.4,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3111201 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 385.4,
            "unit": "ns/op",
            "extra": "3111201 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3111201 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3111201 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.313,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.313,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3122,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3122,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 118358,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 118358,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9593,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "120748 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9593,
            "unit": "ns/op",
            "extra": "120748 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "120748 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "120748 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.26,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17409673 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.26,
            "unit": "ns/op",
            "extra": "17409673 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17409673 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17409673 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 336.7,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3648345 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 336.7,
            "unit": "ns/op",
            "extra": "3648345 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3648345 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3648345 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "ebedc37ffbf51aa0dabf43c24cce52c357bf0f06",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-18T03:32:06Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/ebedc37ffbf51aa0dabf43c24cce52c357bf0f06"
        },
        "date": 1792295326159,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 402.7,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2991080 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 402.7,
            "unit": "ns/op",
            "extra": "2991080 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2991080 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2991080 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 385,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3112418 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 385,
            "unit": "ns/op",
            "extra": "3112418 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3112418 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3112418 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3121,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3121,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3157,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3157,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 119960,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 119960,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9685,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "121588 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9685,
            "unit": "ns/op",
            "extra": "121588 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "121588 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "121588 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.49,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17494395 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.49,
            "unit": "ns/op",
            "extra": "17494395 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17494395 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17494395 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 330.1,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3696598 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 330.1,
            "unit": "ns/op",
            "extra": "3696598 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3696598 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3696598 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "0c6a143c2abd8a13d4b72ee6dbb96888fa499b80",
          "message": "chore(deps): update module github.com/philhofer/fwd to v1.2.1\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-19T03:28:07Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/0c6a143c2abd8a13d4b72ee6dbb96888fa499b80"
        },
        "date": 1792381563936,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 394.5,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2920762 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 394.5,
            "unit": "ns/op",
            "extra": "2920762 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2920762 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2920762 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 385.2,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3106101 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 385.2,
            "unit": "ns/op",
            "extra": "3106101 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3106101 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3106101 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3121,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3121,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3125,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3125,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 117119,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 117119,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9598,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "123265 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9598,
            "unit": "ns/op",
            "extra": "123265 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "123265 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "123265 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.37,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17516643 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.37,
            "unit": "ns/op",
            "extra": "17516643 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17516643 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17516643 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 325.8,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3700653 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 325.8,
            "unit": "ns/op",
            "extra": "3700653 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3700653 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3700653 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "b576bb19b124164b0c16a261e4da638aa085ee79",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-21T03:35:55Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/b576bb19b124164b0c16a261e4da638aa085ee79"
        },
        "date": 1792554748430,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 421.6,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3107919 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 421.6,
            "unit": "ns/op",
            "extra": "3107919 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3107919 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3107919 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 361.5,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3354326 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 361.5,
            "unit": "ns/op",
            "extra": "3354326 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3354326 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3354326 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2897,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2897,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2903,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2903,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 58837,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "20596 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 58837,
            "unit": "ns/op",
            "extra": "20596 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "20596 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "20596 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 5990,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "199953 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 5990,
            "unit": "ns/op",
            "extra": "199953 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "199953 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "199953 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 65.97,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "18109054 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 65.97,
            "unit": "ns/op",
            "extra": "18109054 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "18109054 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "18109054 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 344.2,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3510106 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 344.2,
            "unit": "ns/op",
            "extra": "3510106 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3510106 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3510106 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "9913fdabfe7e9c01447c4ea4974e3f23584f4f0e",
          "message": "chore(deps): update module github.com/gofiber/schema to v1.9.0\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-23T03:26:57Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/9913fdabfe7e9c01447c4ea4974e3f23584f4f0e"
        },
        "date": 1792726968198,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 318.8,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3930148 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 318.8,
            "unit": "ns/op",
            "extra": "3930148 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3930148 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3930148 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 378.3,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3180610 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 378.3,
            "unit": "ns/op",
            "extra": "3180610 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3180610 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3180610 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2809,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2809,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.274,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.274,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 87421,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "13494 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 87421,
            "unit": "ns/op",
            "extra": "13494 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "13494 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "13494 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9021,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "133162 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9021,
            "unit": "ns/op",
            "extra": "133162 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "133162 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "133162 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 51.91,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "22997641 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 51.91,
            "unit": "ns/op",
            "extra": "22997641 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "22997641 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "22997641 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 243.5,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4907821 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 243.5,
            "unit": "ns/op",
            "extra": "4907821 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4907821 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4907821 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "61d633dfeb9134ba96b02e5010d8e2d009d2983d",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-24T03:29:51Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/61d633dfeb9134ba96b02e5010d8e2d009d2983d"
        },
        "date": 1792813541721,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 394.9,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3089979 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 394.9,
            "unit": "ns/op",
            "extra": "3089979 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3089979 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3089979 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 397.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3005624 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 397.8,
            "unit": "ns/op",
            "extra": "3005624 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3005624 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3005624 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3119,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3119,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3123,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3123,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 115242,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 115242,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9636,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "123295 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9636,
            "unit": "ns/op",
            "extra": "123295 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "123295 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "123295 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.74,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17544962 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.74,
            "unit": "ns/op",
            "extra": "17544962 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17544962 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17544962 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 325.6,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3678330 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 325.6,
            "unit": "ns/op",
            "extra": "3678330 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3678330 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3678330 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "61cc52380f297d4be5347b6ab4daffd59eeba24b",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-25T03:36:45Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/61cc52380f297d4be5347b6ab4daffd59eeba24b"
        },
        "date": 1792900389737,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 348,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3603000 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 348,
            "unit": "ns/op",
            "extra": "3603000 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3603000 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3603000 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 376,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3188389 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 376,
            "unit": "ns/op",
            "extra": "3188389 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3188389 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3188389 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2775,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2775,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2744,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2744,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 88784,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "13386 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 88784,
            "unit": "ns/op",
            "extra": "13386 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "13386 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "13386 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9244,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "119134 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9244,
            "unit": "ns/op",
            "extra": "119134 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "119134 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "119134 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 51.68,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "23169122 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 51.68,
            "unit": "ns/op",
            "extra": "23169122 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "23169122 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "23169122 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 246.3,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4779322 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 246.3,
            "unit": "ns/op",
            "extra": "4779322 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4779322 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4779322 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "bb919aea906bd5f60cb272835ef525908a72093f",
          "message": "chore(deps): update module github.com/prometheus/procfs to v0.23.0\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-26T03:36:29Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/bb919aea906bd5f60cb272835ef525908a72093f"
        },
        "date": 1792986846571,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 317,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3541614 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 317,
            "unit": "ns/op",
            "extra": "3541614 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3541614 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3541614 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 376.2,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3187903 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 376.2,
            "unit": "ns/op",
            "extra": "3187903 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3187903 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3187903 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2735,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2735,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2735,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2735,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 88667,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "13518 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 88667,
            "unit": "ns/op",
            "extra": "13518 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "13518 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "13518 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9146,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "132826 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9146,
            "unit": "ns/op",
            "extra": "132826 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "132826 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "132826 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 51.77,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "23068116 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 51.77,
            "unit": "ns/op",
            "extra": "23068116 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "23068116 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "23068116 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 252.1,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4874178 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 252.1,
            "unit": "ns/op",
            "extra": "4874178 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4874178 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4874178 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "b283c43a12bd2b128b6490656a3e88ac639a6fb0",
          "message": "chore(deps): update module github.com/molecule-man/go-brrr to v1.3.1\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-27T03:25:15Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/b283c43a12bd2b128b6490656a3e88ac639a6fb0"
        },
        "date": 1793072640886,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 383.2,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3138663 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 383.2,
            "unit": "ns/op",
            "extra": "3138663 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3138663 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3138663 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 387.1,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3107994 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 387.1,
            "unit": "ns/op",
            "extra": "3107994 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3107994 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3107994 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.313,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.313,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3149,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3149,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 49537,
            "unit": "ns/op\t    2514 B/op\t      36 allocs/op",
            "extra": "24544 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 49537,
            "unit": "ns/op",
            "extra": "24544 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "24544 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "24544 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 8674,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "134727 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 8674,
            "unit": "ns/op",
            "extra": "134727 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "134727 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "134727 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.5,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17352693 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.5,
            "unit": "ns/op",
            "extra": "17352693 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17352693 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17352693 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 329.2,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3602157 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 329.2,
            "unit": "ns/op",
            "extra": "3602157 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3602157 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3602157 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "dd66f8e84a58e604b3ea766e190c0057d7b2ef81",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-29T03:21:08Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/dd66f8e84a58e604b3ea766e190c0057d7b2ef81"
        },
        "date": 1793245004254,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 419.5,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3087730 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 419.5,
            "unit": "ns/op",
            "extra": "3087730 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3087730 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3087730 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 489.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "2469141 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 489.9,
            "unit": "ns/op",
            "extra": "2469141 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "2469141 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "2469141 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3539,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3539,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3534,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3534,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 110962,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 110962,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11190,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "106785 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11190,
            "unit": "ns/op",
            "extra": "106785 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "106785 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "106785 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 67.94,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "15500733 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 67.94,
            "unit": "ns/op",
            "extra": "15500733 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "15500733 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "15500733 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 321.5,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3828896 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 321.5,
            "unit": "ns/op",
            "extra": "3828896 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3828896 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3828896 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "00582d3203d1845b1360e0b5071fbea2877dfad3",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-30T03:21:11Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/00582d3203d1845b1360e0b5071fbea2877dfad3"
        },
        "date": 1793331619081,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 410.9,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3068098 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 410.9,
            "unit": "ns/op",
            "extra": "3068098 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3068098 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3068098 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 386.6,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3109274 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 386.6,
            "unit": "ns/op",
            "extra": "3109274 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3109274 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3109274 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3155,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3155,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3125,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3125,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 117816,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 117816,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9362,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "121482 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9362,
            "unit": "ns/op",
            "extra": "121482 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "121482 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "121482 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.42,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17465494 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.42,
            "unit": "ns/op",
            "extra": "17465494 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17465494 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17465494 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 329.5,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3480108 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 329.5,
            "unit": "ns/op",
            "extra": "3480108 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3480108 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3480108 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "24106f82be8110f3e12845afb184a9492f7c2107",
          "message": "chore(deps): update dependency minimatch@<9.0.9 to v11\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-10-31T03:23:46Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/24106f82be8110f3e12845afb184a9492f7c2107"
        },
        "date": 1793418156687,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 347.5,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3629380 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 347.5,
            "unit": "ns/op",
            "extra": "3629380 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3629380 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3629380 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 376.3,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3062936 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 376.3,
            "unit": "ns/op",
            "extra": "3062936 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3062936 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3062936 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2744,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2744,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.274,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.274,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 86360,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "13766 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 86360,
            "unit": "ns/op",
            "extra": "13766 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "13766 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "13766 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 8846,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "134253 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 8846,
            "unit": "ns/op",
            "extra": "134253 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "134253 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "134253 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 52.95,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "21629997 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 52.95,
            "unit": "ns/op",
            "extra": "21629997 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "21629997 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "21629997 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 245.8,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4850922 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 245.8,
            "unit": "ns/op",
            "extra": "4850922 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4850922 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4850922 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "9be1d85bf9c2e78f6d15e4f73587c2a87fa69a00",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-02T03:18:39Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/9be1d85bf9c2e78f6d15e4f73587c2a87fa69a00"
        },
        "date": 1793590534435,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 325.5,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3742274 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 325.5,
            "unit": "ns/op",
            "extra": "3742274 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3742274 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3742274 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 376.5,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3116294 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 376.5,
            "unit": "ns/op",
            "extra": "3116294 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3116294 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3116294 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2737,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2737,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2736,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2736,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 87463,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "13579 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 87463,
            "unit": "ns/op",
            "extra": "13579 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "13579 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "13579 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 8734,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "134553 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 8734,
            "unit": "ns/op",
            "extra": "134553 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "134553 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "134553 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 52.43,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "22921876 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 52.43,
            "unit": "ns/op",
            "extra": "22921876 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "22921876 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "22921876 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 243.6,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4904749 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 243.6,
            "unit": "ns/op",
            "extra": "4904749 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4904749 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4904749 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "eec24a58944575da52f4ba47ca7b61f3b1011110",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-03T03:17:52Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/eec24a58944575da52f4ba47ca7b61f3b1011110"
        },
        "date": 1793676965645,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 255.1,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "4941644 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 255.1,
            "unit": "ns/op",
            "extra": "4941644 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "4941644 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "4941644 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 288.7,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4210766 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 288.7,
            "unit": "ns/op",
            "extra": "4210766 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4210766 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4210766 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2332,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2332,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2302,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2302,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 82884,
            "unit": "ns/op\t    2514 B/op\t      36 allocs/op",
            "extra": "14233 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 82884,
            "unit": "ns/op",
            "extra": "14233 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "14233 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "14233 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 7571,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "164330 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 7571,
            "unit": "ns/op",
            "extra": "164330 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "164330 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "164330 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 70.91,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "16730817 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 70.91,
            "unit": "ns/op",
            "extra": "16730817 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "16730817 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "16730817 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 184.3,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "6416679 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 184.3,
            "unit": "ns/op",
            "extra": "6416679 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "6416679 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "6416679 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "819465e83f8d2e6e1c56080125b4cc70f137d0c4",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-05T03:15:22Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/819465e83f8d2e6e1c56080125b4cc70f137d0c4"
        },
        "date": 1793849509589,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 389.8,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3040767 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 389.8,
            "unit": "ns/op",
            "extra": "3040767 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3040767 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3040767 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 278.3,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4292413 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 278.3,
            "unit": "ns/op",
            "extra": "4292413 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4292413 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4292413 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.323,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.323,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.321,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.321,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 51685,
            "unit": "ns/op\t    2514 B/op\t      36 allocs/op",
            "extra": "23452 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 51685,
            "unit": "ns/op",
            "extra": "23452 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "23452 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "23452 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 5038,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "226840 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 5038,
            "unit": "ns/op",
            "extra": "226840 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "226840 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "226840 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 66.76,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17792673 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 66.76,
            "unit": "ns/op",
            "extra": "17792673 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17792673 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17792673 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 317.4,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3883308 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 317.4,
            "unit": "ns/op",
            "extra": "3883308 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3883308 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3883308 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "ad5b03ba602a56d7625cb76fb7f6886b35b986ce",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-06T03:18:12Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/ad5b03ba602a56d7625cb76fb7f6886b35b986ce"
        },
        "date": 1793936239752,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 417.7,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2921706 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 417.7,
            "unit": "ns/op",
            "extra": "2921706 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2921706 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2921706 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 384.4,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3121144 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 384.4,
            "unit": "ns/op",
            "extra": "3121144 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3121144 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3121144 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3114,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3114,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3132,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3132,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 118106,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 118106,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9617,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "120972 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9617,
            "unit": "ns/op",
            "extra": "120972 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "120972 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "120972 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.28,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17548474 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.28,
            "unit": "ns/op",
            "extra": "17548474 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17548474 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17548474 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 321.8,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3685141 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 321.8,
            "unit": "ns/op",
            "extra": "3685141 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3685141 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3685141 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "015f48b468954d3a6a997b828a80dc6c32420758",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-07T03:19:25Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/015f48b468954d3a6a997b828a80dc6c32420758"
        },
        "date": 1794022616211,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 399.7,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2813910 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 399.7,
            "unit": "ns/op",
            "extra": "2813910 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2813910 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2813910 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 385.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3112555 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 385.8,
            "unit": "ns/op",
            "extra": "3112555 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3112555 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3112555 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3123,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3123,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3134,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3134,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 118225,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 118225,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9703,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "118184 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9703,
            "unit": "ns/op",
            "extra": "118184 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "118184 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "118184 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.52,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17608398 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.52,
            "unit": "ns/op",
            "extra": "17608398 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17608398 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17608398 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 324.7,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3649069 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 324.7,
            "unit": "ns/op",
            "extra": "3649069 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3649069 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3649069 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "c38916aebbb616c62abb5dd22500bbd1b8d1bfb8",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-08T03:17:55Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/c38916aebbb616c62abb5dd22500bbd1b8d1bfb8"
        },
        "date": 1794108727741,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 440.3,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2895793 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 440.3,
            "unit": "ns/op",
            "extra": "2895793 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2895793 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2895793 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 293.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3975499 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 293.8,
            "unit": "ns/op",
            "extra": "3975499 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3975499 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3975499 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3411,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3411,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3389,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3389,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 55280,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "21709 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 55280,
            "unit": "ns/op",
            "extra": "21709 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "21709 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "21709 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 5569,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "209696 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 5569,
            "unit": "ns/op",
            "extra": "209696 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "209696 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "209696 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 70.78,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "16904904 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 70.78,
            "unit": "ns/op",
            "extra": "16904904 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "16904904 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "16904904 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 339.8,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3546558 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 339.8,
            "unit": "ns/op",
            "extra": "3546558 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3546558 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3546558 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "distinct": true,
          "id": "2e0f095ea99e2cda263acf82621e148b9e4b9134",
          "message": "ci(runners): run shared workflows on self-hosted runners\n\nThe pr, autoupdate and release workflows now pass runner: self-hosted. The macOS and Windows release legs stay on GitHub-hosted runners.",
          "timestamp": "2026-11-08T03:55:12Z",
          "tree_id": "2b989e430b16c5c5a1d60b1db4672144c484ac58",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/2e0f095ea99e2cda263acf82621e148b9e4b9134"
        },
        "date": 1794111167774,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 388.1,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3160044 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 388.1,
            "unit": "ns/op",
            "extra": "3160044 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3160044 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3160044 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 385.1,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3108771 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 385.1,
            "unit": "ns/op",
            "extra": "3108771 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3108771 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3108771 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3117,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3117,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3117,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3117,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 119710,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 119710,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9814,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "119768 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9814,
            "unit": "ns/op",
            "extra": "119768 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "119768 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "119768 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.74,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17581586 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.74,
            "unit": "ns/op",
            "extra": "17581586 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17581586 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17581586 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 328.7,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3457575 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 328.7,
            "unit": "ns/op",
            "extra": "3457575 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3457575 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3457575 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "cc0f56f6dbeec02f6e859253037b5282578245e1",
          "message": "chore(deps): update dependency jsdom to v31\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-10T03:17:34Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/cc0f56f6dbeec02f6e859253037b5282578245e1"
        },
        "date": 1794281753121,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 407.2,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2903944 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 407.2,
            "unit": "ns/op",
            "extra": "2903944 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2903944 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2903944 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 489.6,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "2465367 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 489.6,
            "unit": "ns/op",
            "extra": "2465367 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "2465367 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "2465367 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3533,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3533,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3534,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3534,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 115166,
            "unit": "ns/op\t    2513 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 115166,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2513,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11921,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "98199 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11921,
            "unit": "ns/op",
            "extra": "98199 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "98199 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "98199 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 67.64,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17620840 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 67.64,
            "unit": "ns/op",
            "extra": "17620840 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17620840 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17620840 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 321,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3818647 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 321,
            "unit": "ns/op",
            "extra": "3818647 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3818647 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3818647 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "d71371674dd5cfc5f8b5bbc9aab8c06e5e42ad39",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-12T03:17:59Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/d71371674dd5cfc5f8b5bbc9aab8c06e5e42ad39"
        },
        "date": 1794454737986,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 398.7,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2992930 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 398.7,
            "unit": "ns/op",
            "extra": "2992930 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2992930 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2992930 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 484.7,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "2466015 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 484.7,
            "unit": "ns/op",
            "extra": "2466015 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "2466015 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "2466015 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3525,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3525,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3523,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3523,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 115874,
            "unit": "ns/op\t    2514 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 115874,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11927,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "95853 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11927,
            "unit": "ns/op",
            "extra": "95853 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "95853 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "95853 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 67.91,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17145084 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 67.91,
            "unit": "ns/op",
            "extra": "17145084 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17145084 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17145084 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 316.7,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3799041 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 316.7,
            "unit": "ns/op",
            "extra": "3799041 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3799041 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3799041 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "3ae90aa0ee04926bcd22a6f790cd00804a30baac",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-13T03:14:52Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/3ae90aa0ee04926bcd22a6f790cd00804a30baac"
        },
        "date": 1794540788743,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 423,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3034042 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 423,
            "unit": "ns/op",
            "extra": "3034042 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3034042 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3034042 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 387.2,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3124183 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 387.2,
            "unit": "ns/op",
            "extra": "3124183 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3124183 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3124183 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3127,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3127,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.312,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.312,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 117927,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 117927,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9725,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "118203 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9725,
            "unit": "ns/op",
            "extra": "118203 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "118203 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "118203 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.03,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17302675 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.03,
            "unit": "ns/op",
            "extra": "17302675 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17302675 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17302675 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 321.6,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3705638 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 321.6,
            "unit": "ns/op",
            "extra": "3705638 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3705638 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3705638 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "138edbede70eebc97cf70db320fb0607e2e34bad",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-14T03:49:04Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/138edbede70eebc97cf70db320fb0607e2e34bad"
        },
        "date": 1794629195281,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 379.3,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3094296 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 379.3,
            "unit": "ns/op",
            "extra": "3094296 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3094296 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3094296 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 240.6,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4967972 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 240.6,
            "unit": "ns/op",
            "extra": "4967972 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4967972 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4967972 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2828,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2828,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2819,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2819,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 45489,
            "unit": "ns/op\t    2514 B/op\t      36 allocs/op",
            "extra": "26468 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 45489,
            "unit": "ns/op",
            "extra": "26468 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2514,
            "unit": "B/op",
            "extra": "26468 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "26468 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 4453,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "261408 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 4453,
            "unit": "ns/op",
            "extra": "261408 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "261408 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "261408 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 59.04,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "20158758 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 59.04,
            "unit": "ns/op",
            "extra": "20158758 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "20158758 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "20158758 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 258.1,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4628970 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 258.1,
            "unit": "ns/op",
            "extra": "4628970 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4628970 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4628970 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "c57c4ccfb0f1d167ec421a442bea0371907eb101",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-15T03:13:55Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/c57c4ccfb0f1d167ec421a442bea0371907eb101"
        },
        "date": 1794713577880,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 374.3,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3187510 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 374.3,
            "unit": "ns/op",
            "extra": "3187510 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3187510 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3187510 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 385.6,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3103014 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 385.6,
            "unit": "ns/op",
            "extra": "3103014 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3103014 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3103014 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3127,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3127,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3142,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3142,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 119027,
            "unit": "ns/op\t    2515 B/op\t      35 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 119027,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 35,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9774,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "120393 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9774,
            "unit": "ns/op",
            "extra": "120393 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "120393 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "120393 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.79,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17456560 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.79,
            "unit": "ns/op",
            "extra": "17456560 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17456560 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17456560 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 330.3,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3708342 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 330.3,
            "unit": "ns/op",
            "extra": "3708342 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3708342 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3708342 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "57cbdcdb67de47ef53593b25f7df7b68337f3066",
          "message": "chore(deps): update dependency @vue/test-utils to v2.6.0\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-17T03:15:17Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/57cbdcdb67de47ef53593b25f7df7b68337f3066"
        },
        "date": 1794886130724,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 319.2,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3778543 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 319.2,
            "unit": "ns/op",
            "extra": "3778543 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3778543 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3778543 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 226.6,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "5302398 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 226.6,
            "unit": "ns/op",
            "extra": "5302398 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "5302398 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "5302398 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2429,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2429,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.235,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.235,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 38751,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "30942 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 38751,
            "unit": "ns/op",
            "extra": "30942 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "30942 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "30942 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 3870,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "308010 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 3870,
            "unit": "ns/op",
            "extra": "308010 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "308010 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "308010 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 53.47,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "22438333 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 53.47,
            "unit": "ns/op",
            "extra": "22438333 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "22438333 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "22438333 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 224.6,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5339602 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 224.6,
            "unit": "ns/op",
            "extra": "5339602 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5339602 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5339602 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "6a37d56e33f31347af2ded2cb678a9645f7b6c6a",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-19T03:16:42Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/6a37d56e33f31347af2ded2cb678a9645f7b6c6a"
        },
        "date": 1795059400674,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 406,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "2882977 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 406,
            "unit": "ns/op",
            "extra": "2882977 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "2882977 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "2882977 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 280.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4265451 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 280.8,
            "unit": "ns/op",
            "extra": "4265451 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4265451 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4265451 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3321,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3321,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3294,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3294,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 51698,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "22921 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 51698,
            "unit": "ns/op",
            "extra": "22921 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "22921 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "22921 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 5162,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "222435 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 5162,
            "unit": "ns/op",
            "extra": "222435 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "222435 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "222435 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.3,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17486802 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.3,
            "unit": "ns/op",
            "extra": "17486802 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17486802 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17486802 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 300,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3990832 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 300,
            "unit": "ns/op",
            "extra": "3990832 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3990832 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3990832 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "de75f677208b087824e57b6b414c841c9c0c5fdd",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-20T03:15:12Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/de75f677208b087824e57b6b414c841c9c0c5fdd"
        },
        "date": 1795145760494,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 319.2,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3728360 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 319.2,
            "unit": "ns/op",
            "extra": "3728360 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3728360 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3728360 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 226.6,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "5293892 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 226.6,
            "unit": "ns/op",
            "extra": "5293892 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "5293892 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "5293892 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.1356,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.1356,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2219,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2219,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 39039,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "30969 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 39039,
            "unit": "ns/op",
            "extra": "30969 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "30969 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "30969 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 3883,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "291554 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 3883,
            "unit": "ns/op",
            "extra": "291554 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "291554 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "291554 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 53.58,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "22334886 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 53.58,
            "unit": "ns/op",
            "extra": "22334886 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "22334886 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "22334886 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 225.2,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5275546 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 225.2,
            "unit": "ns/op",
            "extra": "5275546 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5275546 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5275546 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "379fd53c7317eba1f10194ac82c6ea13091d238a",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-21T03:14:29Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/379fd53c7317eba1f10194ac82c6ea13091d238a"
        },
        "date": 1795231991506,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 319,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3710589 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 319,
            "unit": "ns/op",
            "extra": "3710589 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3710589 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3710589 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 229.1,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "5265540 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 229.1,
            "unit": "ns/op",
            "extra": "5265540 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "5265540 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "5265540 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2074,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2074,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.1475,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.1475,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 40081,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "29856 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 40081,
            "unit": "ns/op",
            "extra": "29856 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "29856 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "29856 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 3910,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "281716 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 3910,
            "unit": "ns/op",
            "extra": "281716 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "281716 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "281716 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 53.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "22178518 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 53.9,
            "unit": "ns/op",
            "extra": "22178518 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "22178518 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "22178518 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 227.1,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5166470 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 227.1,
            "unit": "ns/op",
            "extra": "5166470 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5166470 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5166470 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "00a2d2f6edabf58187707b685a19480507016576",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-22T03:15:48Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/00a2d2f6edabf58187707b685a19480507016576"
        },
        "date": 1795318501901,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 309.6,
            "unit": "ns/op\t    1664 B/op\t       3 allocs/op",
            "extra": "3357796 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 309.6,
            "unit": "ns/op",
            "extra": "3357796 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1664,
            "unit": "B/op",
            "extra": "3357796 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 3,
            "unit": "allocs/op",
            "extra": "3357796 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 376.5,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3195525 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 376.5,
            "unit": "ns/op",
            "extra": "3195525 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3195525 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3195525 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2748,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2748,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2741,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2741,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 91525,
            "unit": "ns/op\t    2515 B/op\t      36 allocs/op",
            "extra": "13375 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 91525,
            "unit": "ns/op",
            "extra": "13375 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2515,
            "unit": "B/op",
            "extra": "13375 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 36,
            "unit": "allocs/op",
            "extra": "13375 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9422,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "132121 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9422,
            "unit": "ns/op",
            "extra": "132121 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "132121 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "132121 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 52.4,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "22796438 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 52.4,
            "unit": "ns/op",
            "extra": "22796438 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "22796438 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "22796438 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 246.1,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4912429 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 246.1,
            "unit": "ns/op",
            "extra": "4912429 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4912429 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4912429 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "518d836c7b0fad6bbc2285be12daddd04bb12a0c",
          "message": "chore(deps): update dependency @testing-library/jest-dom to v8\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-24T03:18:45Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/518d836c7b0fad6bbc2285be12daddd04bb12a0c"
        },
        "date": 1795491680789,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 140.2,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "7966646 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 140.2,
            "unit": "ns/op",
            "extra": "7966646 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "7966646 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "7966646 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 294.3,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3983925 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 294.3,
            "unit": "ns/op",
            "extra": "3983925 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3983925 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3983925 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2099,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2099,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2176,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2176,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 107211,
            "unit": "ns/op\t    2844 B/op\t      42 allocs/op",
            "extra": "9756 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 107211,
            "unit": "ns/op",
            "extra": "9756 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "9756 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "9756 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11747,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "97168 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11747,
            "unit": "ns/op",
            "extra": "97168 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "97168 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "97168 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 47.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "29370681 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 47.9,
            "unit": "ns/op",
            "extra": "29370681 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "29370681 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "29370681 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 247.2,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4875597 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 247.2,
            "unit": "ns/op",
            "extra": "4875597 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4875597 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4875597 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "426225bd14b4ff97be0fa9a195f68d4c6f933ac5",
          "message": "chore(deps): update module github.com/valyala/fasthttp to v1.80.0\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-26T03:16:45Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/426225bd14b4ff97be0fa9a195f68d4c6f933ac5"
        },
        "date": 1795664509353,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 145.2,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "8413678 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 145.2,
            "unit": "ns/op",
            "extra": "8413678 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "8413678 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "8413678 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 311.1,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3855534 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 311.1,
            "unit": "ns/op",
            "extra": "3855534 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3855534 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3855534 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2403,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2403,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.25,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.25,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 122833,
            "unit": "ns/op\t    2844 B/op\t      41 allocs/op",
            "extra": "9800 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 122833,
            "unit": "ns/op",
            "extra": "9800 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "9800 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "9800 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11587,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "102802 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11587,
            "unit": "ns/op",
            "extra": "102802 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "102802 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "102802 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 42.34,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "26256487 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 42.34,
            "unit": "ns/op",
            "extra": "26256487 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "26256487 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "26256487 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 238.4,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5297902 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 238.4,
            "unit": "ns/op",
            "extra": "5297902 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5297902 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5297902 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "1432c7176b291eca4435e5b93e5f51b48930075b",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-27T03:16:49Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/1432c7176b291eca4435e5b93e5f51b48930075b"
        },
        "date": 1795750989249,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 147.1,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "9002739 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 147.1,
            "unit": "ns/op",
            "extra": "9002739 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "9002739 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "9002739 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 311.7,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3662887 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 311.7,
            "unit": "ns/op",
            "extra": "3662887 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3662887 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3662887 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2258,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2258,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2144,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2144,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 123540,
            "unit": "ns/op\t    2844 B/op\t      41 allocs/op",
            "extra": "9558 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 123540,
            "unit": "ns/op",
            "extra": "9558 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "9558 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "9558 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 12372,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "100194 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 12372,
            "unit": "ns/op",
            "extra": "100194 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "100194 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "100194 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 41.65,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "28717525 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 41.65,
            "unit": "ns/op",
            "extra": "28717525 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "28717525 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "28717525 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 225.1,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5094184 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 225.1,
            "unit": "ns/op",
            "extra": "5094184 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5094184 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5094184 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "distinct": true,
          "id": "2de0bf029d3f1cd6b6ec2469dbeffd88899fb551",
          "message": "feat(security): defer scans when the disk is low on space\n\nScanners unpack packages in the temp dir. When the volume is full, every\nscan fails, and the same full volume can stop the metadata database.\n\nThe new security.min_free_bytes setting defers a scan while the temp dir\nhas less free space than the limit. The deferred scan records an\ninfrastructure error, so the existing retry path scans it again later.\nA failed measurement does not block scans. The default is 0, which\nkeeps the check off.",
          "timestamp": "2026-11-27T10:48:03Z",
          "tree_id": "8bbdf68de835c82e410d96db0d146c1a99fdc26f",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/2de0bf029d3f1cd6b6ec2469dbeffd88899fb551"
        },
        "date": 1795777971849,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 131.3,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "9198094 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 131.3,
            "unit": "ns/op",
            "extra": "9198094 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "9198094 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "9198094 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 312.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3951086 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 312.8,
            "unit": "ns/op",
            "extra": "3951086 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3951086 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3951086 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2218,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2218,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2137,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2137,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 108930,
            "unit": "ns/op\t    2844 B/op\t      42 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 108930,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11963,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "102171 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11963,
            "unit": "ns/op",
            "extra": "102171 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "102171 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "102171 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 43.84,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "25881760 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 43.84,
            "unit": "ns/op",
            "extra": "25881760 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "25881760 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "25881760 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 225.2,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5233706 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 225.2,
            "unit": "ns/op",
            "extra": "5233706 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5233706 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5233706 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "distinct": true,
          "id": "7fcbbcab0b71708d8dbffec19ef4e00a16020289",
          "message": "fix(scanner): delete the modules govulncheck downloads after each scan\n\nEach govulncheck scan resolves the full dependency tree of the module.\nThe scanner kept these modules in the shared Go module cache. On the\ndeployed host that cache grew to 13G, which is nine times the size of\nthe packages the proxy serves.\n\nThe scan now sets GOMODCACHE to a directory inside its temp dir. The\ndirectory is deleted when the scan ends. GOFLAGS adds -modcacherw,\nbecause Go makes the module cache read-only and RemoveAll cannot\ndelete it otherwise. A failed delete is logged.",
          "timestamp": "2026-11-27T13:51:31Z",
          "tree_id": "019b97032ee4eedcf95be6b87cedaf6391a565f3",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/7fcbbcab0b71708d8dbffec19ef4e00a16020289"
        },
        "date": 1795789510333,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 154.9,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "7132578 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 154.9,
            "unit": "ns/op",
            "extra": "7132578 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "7132578 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "7132578 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 302.7,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3717356 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 302.7,
            "unit": "ns/op",
            "extra": "3717356 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3717356 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3717356 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2227,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2227,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2257,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2257,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 109321,
            "unit": "ns/op\t    2844 B/op\t      42 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 109321,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 12046,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "100420 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 12046,
            "unit": "ns/op",
            "extra": "100420 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "100420 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "100420 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 41.44,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "26257947 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 41.44,
            "unit": "ns/op",
            "extra": "26257947 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "26257947 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "26257947 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 217.6,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5356724 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 217.6,
            "unit": "ns/op",
            "extra": "5356724 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5356724 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5356724 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f9580a7c2385ecac03f1cbd11c77d2632034ccc5",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-28T03:16:37Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/f9580a7c2385ecac03f1cbd11c77d2632034ccc5"
        },
        "date": 1795837064488,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 143.6,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "8718741 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 143.6,
            "unit": "ns/op",
            "extra": "8718741 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "8718741 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "8718741 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 314.6,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3897866 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 314.6,
            "unit": "ns/op",
            "extra": "3897866 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3897866 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3897866 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2154,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2154,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2171,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2171,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 110018,
            "unit": "ns/op\t    2844 B/op\t      42 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 110018,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11894,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "100617 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11894,
            "unit": "ns/op",
            "extra": "100617 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "100617 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "100617 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 43.53,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "28534315 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 43.53,
            "unit": "ns/op",
            "extra": "28534315 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "28534315 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "28534315 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 224.9,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5365030 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 224.9,
            "unit": "ns/op",
            "extra": "5365030 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5365030 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5365030 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "d8c4607b60a017461e80dbfbbc4acfa73c4b3471",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-11-29T03:20:57Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/d8c4607b60a017461e80dbfbbc4acfa73c4b3471"
        },
        "date": 1795923969499,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 892.3,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "1635798 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 892.3,
            "unit": "ns/op",
            "extra": "1635798 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "1635798 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "1635798 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 362.3,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3178915 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 362.3,
            "unit": "ns/op",
            "extra": "3178915 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3178915 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3178915 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.4132,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.4132,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3921,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3921,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 182780,
            "unit": "ns/op\t    2846 B/op\t      41 allocs/op",
            "extra": "7300 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 182780,
            "unit": "ns/op",
            "extra": "7300 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2846,
            "unit": "B/op",
            "extra": "7300 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "7300 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 21165,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "61383 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 21165,
            "unit": "ns/op",
            "extra": "61383 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "61383 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "61383 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 58.22,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "22362242 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 58.22,
            "unit": "ns/op",
            "extra": "22362242 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "22362242 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "22362242 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 469.4,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "2752954 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 469.4,
            "unit": "ns/op",
            "extra": "2752954 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "2752954 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "2752954 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "distinct": true,
          "id": "f367ce618eb14ce9cb977403c7d760194e2c11d8",
          "message": "fix(scanner): stop trivy scans from updating the database\n\nEach trivy scan updated the vulnerability database when the database was\nstale. Six concurrent rescans then downloaded it at the same time. A\ndownload took about 11 seconds alone and 38 seconds under contention.\nFive of six trivy processes crashed with SIGBUS, because they read a\ndatabase that another process replaced. The other scans hit their timeout.\n\nScans now run with --skip-db-update. A refresh loop updates the database\nevery 6 hours (trivy.db_update_interval). Scans hold a read lock and an\nupdate holds the write lock, so an update never replaces the database\nunder a running scan. A scan that finds no database downloads it once\nbefore it scans.\n\nThe grype refresh loop moves to the dbrefresh package, which both scanners\nuse.",
          "timestamp": "2026-12-01T03:20:49Z",
          "tree_id": "9ad3a546f3d5327381ceea6e939fa34b5bf58759",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/f367ce618eb14ce9cb977403c7d760194e2c11d8"
        },
        "date": 1796096507570,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 239.4,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "4889979 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 239.4,
            "unit": "ns/op",
            "extra": "4889979 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "4889979 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "4889979 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 366.7,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3332694 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 366.7,
            "unit": "ns/op",
            "extra": "3332694 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3332694 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3332694 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2928,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2928,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2679,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2679,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 141024,
            "unit": "ns/op\t    2843 B/op\t      41 allocs/op",
            "extra": "8709 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 141024,
            "unit": "ns/op",
            "extra": "8709 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "8709 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "8709 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 17558,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "94296 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 17558,
            "unit": "ns/op",
            "extra": "94296 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "94296 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "94296 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 46.94,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "26348323 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 46.94,
            "unit": "ns/op",
            "extra": "26348323 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "26348323 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "26348323 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 282.9,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3934822 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 282.9,
            "unit": "ns/op",
            "extra": "3934822 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3934822 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3934822 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "0cc501bba4845e72e8ab46232194d5307d130639",
          "message": "chore(deps): update module github.com/aws/aws-sdk-go-v2/service/s3 to v1.117.0\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-02T03:20:02Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/0cc501bba4845e72e8ab46232194d5307d130639"
        },
        "date": 1796183164049,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 242.5,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "4804940 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 242.5,
            "unit": "ns/op",
            "extra": "4804940 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "4804940 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "4804940 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 321.2,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3563634 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 321.2,
            "unit": "ns/op",
            "extra": "3563634 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3563634 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3563634 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2564,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2564,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2467,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2467,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 142655,
            "unit": "ns/op\t    2844 B/op\t      41 allocs/op",
            "extra": "8557 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 142655,
            "unit": "ns/op",
            "extra": "8557 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "8557 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "8557 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 13870,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "86692 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 13870,
            "unit": "ns/op",
            "extra": "86692 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "86692 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "86692 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 48.25,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "24564932 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 48.25,
            "unit": "ns/op",
            "extra": "24564932 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "24564932 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "24564932 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 265.6,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3912553 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 265.6,
            "unit": "ns/op",
            "extra": "3912553 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3912553 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3912553 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "3cb6b6489eb44629d4bbe969c608bb5eea20a1f1",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-03T03:29:54Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/3cb6b6489eb44629d4bbe969c608bb5eea20a1f1"
        },
        "date": 1796270989143,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 550.8,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "2064582 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 550.8,
            "unit": "ns/op",
            "extra": "2064582 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "2064582 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "2064582 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 381.4,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "2948688 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 381.4,
            "unit": "ns/op",
            "extra": "2948688 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "2948688 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "2948688 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3292,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3292,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3456,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3456,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 187044,
            "unit": "ns/op\t    2844 B/op\t      41 allocs/op",
            "extra": "7630 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 187044,
            "unit": "ns/op",
            "extra": "7630 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "7630 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "7630 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 16849,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "60805 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 16849,
            "unit": "ns/op",
            "extra": "60805 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "60805 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "60805 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 58.54,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17743204 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 58.54,
            "unit": "ns/op",
            "extra": "17743204 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17743204 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17743204 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 389.9,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3233540 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 389.9,
            "unit": "ns/op",
            "extra": "3233540 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3233540 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3233540 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a8faa6061f19bf5ebbd8308b45456d5f37be5d1e",
          "message": "ci(pr): grant actions read so the shared PR checks start (#242)\n\n* ci(pr): grant actions read so the shared PR checks start\n\ngo-pr.yaml's CodeQL job asks for actions: read. A reusable workflow cannot ask\nfor more than its caller grants, so the whole PR run failed at startup with no\njobs. Grant the missing scope.\n\n* fix(deps): bump gorilla/websocket past GO-2026-6278\n\ngovulncheck reports the weak WebSocket mask-key PRNG in v1.5.3; the fix is\nv1.5.4-0.20240701034025-d67f41855da4.\n\n* test(scanner): drop the unused resultStore.saved helper\n\nstaticcheck U1000: the tests read store.savedResults directly, so the helper\nhas no callers.\n\n---------\n\nCo-authored-by: Bug Fixer <bugfixer@openbot.local>",
          "timestamp": "2026-12-03T12:22:46Z",
          "tree_id": "abb0a0dea59d8f534ae15156446d510b6e93eaa1",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/a8faa6061f19bf5ebbd8308b45456d5f37be5d1e"
        },
        "date": 1796301816002,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 199,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "6482874 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 199,
            "unit": "ns/op",
            "extra": "6482874 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "6482874 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "6482874 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 320.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3779451 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 320.9,
            "unit": "ns/op",
            "extra": "3779451 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3779451 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3779451 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2691,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2691,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2509,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2509,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 139867,
            "unit": "ns/op\t    2845 B/op\t      41 allocs/op",
            "extra": "8822 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 139867,
            "unit": "ns/op",
            "extra": "8822 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2845,
            "unit": "B/op",
            "extra": "8822 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "8822 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 13612,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "90460 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 13612,
            "unit": "ns/op",
            "extra": "90460 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "90460 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "90460 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 47.21,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "25155296 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 47.21,
            "unit": "ns/op",
            "extra": "25155296 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "25155296 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "25155296 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 248.5,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4612327 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 248.5,
            "unit": "ns/op",
            "extra": "4612327 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4612327 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4612327 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "c0d8466c6c14ad0629e45f826cbde4861d51c0dc",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-04T03:25:54Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/c0d8466c6c14ad0629e45f826cbde4861d51c0dc"
        },
        "date": 1796358823387,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 343.2,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "4308841 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 343.2,
            "unit": "ns/op",
            "extra": "4308841 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "4308841 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "4308841 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 341.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3514123 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 341.8,
            "unit": "ns/op",
            "extra": "3514123 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3514123 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3514123 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2762,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2762,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2896,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2896,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 156748,
            "unit": "ns/op\t    2842 B/op\t      41 allocs/op",
            "extra": "7684 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 156748,
            "unit": "ns/op",
            "extra": "7684 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2842,
            "unit": "B/op",
            "extra": "7684 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "7684 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 14642,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "76708 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 14642,
            "unit": "ns/op",
            "extra": "76708 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "76708 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "76708 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 49.87,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "23457097 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 49.87,
            "unit": "ns/op",
            "extra": "23457097 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "23457097 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "23457097 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 274.1,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4102965 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 274.1,
            "unit": "ns/op",
            "extra": "4102965 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4102965 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4102965 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "ae9f37d3368cffeb42841e9698d3641cdbcfb247",
          "message": "chore(deps): update module golang.org/x/crypto to v0.60.0\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-07T03:37:19Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/ae9f37d3368cffeb42841e9698d3641cdbcfb247"
        },
        "date": 1796621627686,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 2861,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "639252 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 2861,
            "unit": "ns/op",
            "extra": "639252 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "639252 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "639252 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 500.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "2725502 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 500.8,
            "unit": "ns/op",
            "extra": "2725502 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "2725502 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "2725502 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3844,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3844,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.4632,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.4632,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 388638,
            "unit": "ns/op\t    2844 B/op\t      41 allocs/op",
            "extra": "3788 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 388638,
            "unit": "ns/op",
            "extra": "3788 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "3788 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "3788 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 34422,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "43917 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 34422,
            "unit": "ns/op",
            "extra": "43917 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "43917 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "43917 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 102.3,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "15870709 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 102.3,
            "unit": "ns/op",
            "extra": "15870709 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "15870709 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "15870709 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 1094,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "1235170 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 1094,
            "unit": "ns/op",
            "extra": "1235170 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "1235170 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "1235170 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "5faf89a41a35d5fbc3bdf20c35d06bacd2b4d588",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-09T03:32:21Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/5faf89a41a35d5fbc3bdf20c35d06bacd2b4d588"
        },
        "date": 1796789564546,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 137.3,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "9164390 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 137.3,
            "unit": "ns/op",
            "extra": "9164390 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "9164390 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "9164390 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 295.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4012700 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 295.8,
            "unit": "ns/op",
            "extra": "4012700 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4012700 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4012700 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2174,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2174,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2161,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2161,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 113726,
            "unit": "ns/op\t    2845 B/op\t      42 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 113726,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2845,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11640,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "101190 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11640,
            "unit": "ns/op",
            "extra": "101190 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "101190 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "101190 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 41.81,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "28397055 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 41.81,
            "unit": "ns/op",
            "extra": "28397055 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "28397055 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "28397055 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 227.5,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5477468 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 227.5,
            "unit": "ns/op",
            "extra": "5477468 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5477468 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5477468 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "c3733cb1d509714839838617929b1136937c9c41",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-10T03:35:30Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/c3733cb1d509714839838617929b1136937c9c41"
        },
        "date": 1796876983368,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 177.9,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "6979011 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 177.9,
            "unit": "ns/op",
            "extra": "6979011 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "6979011 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "6979011 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 302.7,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3920964 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 302.7,
            "unit": "ns/op",
            "extra": "3920964 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3920964 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3920964 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2228,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2228,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2199,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2199,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 117001,
            "unit": "ns/op\t    2843 B/op\t      41 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 117001,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11810,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "98371 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11810,
            "unit": "ns/op",
            "extra": "98371 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "98371 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "98371 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 42.18,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "27525217 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 42.18,
            "unit": "ns/op",
            "extra": "27525217 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "27525217 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "27525217 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 230.7,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5221764 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 230.7,
            "unit": "ns/op",
            "extra": "5221764 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5221764 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5221764 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "b66c515b19a2a2070eafffc871d74d6785c12196",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-13T03:36:27Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/b66c515b19a2a2070eafffc871d74d6785c12196"
        },
        "date": 1797139396967,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 234.3,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "6463615 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 234.3,
            "unit": "ns/op",
            "extra": "6463615 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "6463615 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "6463615 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 311.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3733792 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 311.8,
            "unit": "ns/op",
            "extra": "3733792 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3733792 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3733792 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2991,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2991,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2601,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2601,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 1305407,
            "unit": "ns/op\t    2844 B/op\t      42 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 1305407,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 151034,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "89798 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 151034,
            "unit": "ns/op",
            "extra": "89798 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "89798 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "89798 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 49.95,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "25389093 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 49.95,
            "unit": "ns/op",
            "extra": "25389093 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "25389093 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "25389093 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 375.1,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4229349 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 375.1,
            "unit": "ns/op",
            "extra": "4229349 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4229349 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4229349 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "distinct": false,
          "id": "68c153ca46d201d870afa3c0e2f5a81b80fd4783",
          "message": "fix(network): keep HTTP/2 working on the redirect hop transport\n\nA module zip fetch follows a redirect from proxy.golang.org to\nstorage.googleapis.com. The hop to the other host uses hopTransport.\nThat transport was a Clone of the main transport with a custom\nDialContext. The clone still offered \"h2\" in ALPN but did not set up\nHTTP/2, so the HTTP/2 SETTINGS frame of the server reached an HTTP/1\nreader. Every uncached Go module zip then failed with 502 and\n\"malformed HTTP response \\x00\\x00\\x12\\x04\".\n\nBoth transports now come from newTransport, which sets\nForceAttemptHTTP2. The private-address guard on the hop dialer stays.\n\nTestCrossHostRedirectToHTTP2Server reproduces the failure against an\nHTTP/2 TLS server and passes after the change. A live fetch of a\n39 MB module zip from proxy.golang.org returned 200.\n\nLean gate: no claim. The model in Access.lean covers the hop\nallowlist, not the HTTP version. Its citation now names newTransport.",
          "timestamp": "2026-12-13T11:18:30Z",
          "tree_id": "8946914ed67097c242f43bf5e1321563874f6887",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/68c153ca46d201d870afa3c0e2f5a81b80fd4783"
        },
        "date": 1797163825898,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 143.8,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "9139326 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 143.8,
            "unit": "ns/op",
            "extra": "9139326 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "9139326 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "9139326 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 298.4,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3978194 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 298.4,
            "unit": "ns/op",
            "extra": "3978194 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3978194 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3978194 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2149,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2149,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2211,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2211,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 109428,
            "unit": "ns/op\t    2845 B/op\t      42 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 109428,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2845,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11597,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "105169 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11597,
            "unit": "ns/op",
            "extra": "105169 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "105169 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "105169 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 40.49,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "27149824 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 40.49,
            "unit": "ns/op",
            "extra": "27149824 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "27149824 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "27149824 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 218.7,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5494478 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 218.7,
            "unit": "ns/op",
            "extra": "5494478 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5494478 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5494478 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f0fed21d902619dd5e2dda19952542a1391eb040",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-17T03:29:19Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/f0fed21d902619dd5e2dda19952542a1391eb040"
        },
        "date": 1797481523122,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 136.6,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "8725887 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 136.6,
            "unit": "ns/op",
            "extra": "8725887 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "8725887 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "8725887 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 299.7,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4003456 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 299.7,
            "unit": "ns/op",
            "extra": "4003456 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4003456 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4003456 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2198,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2198,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2223,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2223,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 112782,
            "unit": "ns/op\t    2844 B/op\t      41 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 112782,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11446,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "103455 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11446,
            "unit": "ns/op",
            "extra": "103455 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "103455 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "103455 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 40.12,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "28725746 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 40.12,
            "unit": "ns/op",
            "extra": "28725746 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "28725746 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "28725746 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 223.1,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5528288 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 223.1,
            "unit": "ns/op",
            "extra": "5528288 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5528288 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5528288 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "4cf325a419c3a79382b8eeea4e6cce0ad4a42ddb",
          "message": "fix(release): cross-compile govulncheck for the scanner image (#262)\n\n* fix(release): cross-compile govulncheck for the scanner image\n\nThe arm64 scanner image ran go install inside QEMU and stalled past\nGoReleaser's 60m timeout on 2026-12-18. Build govulncheck on the build\nplatform with GOARCH=${TARGETARCH} and copy the binary in.\n\n* fix(release): keep the scanner image entrypoint unchanged\n\nThe cross-compile change accidentally dropped the ENTRYPOINT line;\nrestore it so the image runs the same command as before.",
          "timestamp": "2026-12-18T16:47:39Z",
          "tree_id": "c3c305d9f67c584d3c012cf9ace52cd463e5abde",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/4cf325a419c3a79382b8eeea4e6cce0ad4a42ddb"
        },
        "date": 1797613722435,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 135.7,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "8595447 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 135.7,
            "unit": "ns/op",
            "extra": "8595447 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "8595447 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "8595447 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 297.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3976819 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 297.8,
            "unit": "ns/op",
            "extra": "3976819 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3976819 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3976819 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2142,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2142,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2229,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2229,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 109675,
            "unit": "ns/op\t    2844 B/op\t      42 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 109675,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11610,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "104305 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11610,
            "unit": "ns/op",
            "extra": "104305 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "104305 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "104305 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 41.47,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "26973032 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 41.47,
            "unit": "ns/op",
            "extra": "26973032 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "26973032 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "26973032 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 218.4,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5482683 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 218.4,
            "unit": "ns/op",
            "extra": "5482683 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5482683 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5482683 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "a18b9e23e39630fd7bb0653590d826a5a25445a8",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-19T03:28:39Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/a18b9e23e39630fd7bb0653590d826a5a25445a8"
        },
        "date": 1797653374842,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 207.6,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "7414954 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 207.6,
            "unit": "ns/op",
            "extra": "7414954 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "7414954 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "7414954 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 312.6,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3735720 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 312.6,
            "unit": "ns/op",
            "extra": "3735720 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3735720 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3735720 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2324,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2324,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2349,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2349,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 129926,
            "unit": "ns/op\t    2843 B/op\t      41 allocs/op",
            "extra": "9092 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 129926,
            "unit": "ns/op",
            "extra": "9092 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "9092 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "9092 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 14532,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "86192 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 14532,
            "unit": "ns/op",
            "extra": "86192 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "86192 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "86192 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 47.87,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "23631922 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 47.87,
            "unit": "ns/op",
            "extra": "23631922 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "23631922 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "23631922 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 269.3,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4850488 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 269.3,
            "unit": "ns/op",
            "extra": "4850488 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4850488 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4850488 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "20d0bc050427a871d1e3b19e949e612eb5bae0f6",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-20T03:28:53Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/20d0bc050427a871d1e3b19e949e612eb5bae0f6"
        },
        "date": 1797739322764,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 334.1,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "3220105 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 334.1,
            "unit": "ns/op",
            "extra": "3220105 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "3220105 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "3220105 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 331.4,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3627583 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 331.4,
            "unit": "ns/op",
            "extra": "3627583 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3627583 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3627583 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2671,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2671,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2593,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2593,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 140921,
            "unit": "ns/op\t    2846 B/op\t      42 allocs/op",
            "extra": "8818 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 140921,
            "unit": "ns/op",
            "extra": "8818 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2846,
            "unit": "B/op",
            "extra": "8818 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "8818 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 13949,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "75027 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 13949,
            "unit": "ns/op",
            "extra": "75027 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "75027 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "75027 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 48.59,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "26565614 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 48.59,
            "unit": "ns/op",
            "extra": "26565614 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "26565614 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "26565614 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 378.7,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3685242 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 378.7,
            "unit": "ns/op",
            "extra": "3685242 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3685242 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3685242 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "4d40d26964d336c31ea7e8686e69ba35ded5351d",
          "message": "Merge pull request #266 from lukaszraczylo/fix/goproxy-upstream-status\n\nfix(proxy): pass upstream 404 and 410 through",
          "timestamp": "2026-12-22T01:43:28Z",
          "tree_id": "a3c172eda7c771648082a87921d8456be9e8af03",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/4d40d26964d336c31ea7e8686e69ba35ded5351d"
        },
        "date": 1797905420866,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 149.1,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "7400343 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 149.1,
            "unit": "ns/op",
            "extra": "7400343 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "7400343 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "7400343 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 305,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3864616 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 305,
            "unit": "ns/op",
            "extra": "3864616 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3864616 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3864616 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2259,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2259,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2199,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2199,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 112855,
            "unit": "ns/op\t    2845 B/op\t      41 allocs/op",
            "extra": "9870 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 112855,
            "unit": "ns/op",
            "extra": "9870 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2845,
            "unit": "B/op",
            "extra": "9870 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "9870 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11802,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "99988 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11802,
            "unit": "ns/op",
            "extra": "99988 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "99988 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "99988 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 43.33,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "27200689 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 43.33,
            "unit": "ns/op",
            "extra": "27200689 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "27200689 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "27200689 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 234.8,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4724529 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 234.8,
            "unit": "ns/op",
            "extra": "4724529 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4724529 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4724529 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "a4a23b05e7bad879818de5d5c0e359905852871d",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-23T03:29:53Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/a4a23b05e7bad879818de5d5c0e359905852871d"
        },
        "date": 1797998363578,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 133.4,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "8848084 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 133.4,
            "unit": "ns/op",
            "extra": "8848084 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "8848084 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "8848084 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 303.4,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3943034 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 303.4,
            "unit": "ns/op",
            "extra": "3943034 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3943034 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3943034 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2252,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2252,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2409,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2409,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 110761,
            "unit": "ns/op\t    2844 B/op\t      42 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 110761,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11497,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "105498 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11497,
            "unit": "ns/op",
            "extra": "105498 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "105498 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "105498 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 42.48,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "26397330 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 42.48,
            "unit": "ns/op",
            "extra": "26397330 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "26397330 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "26397330 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 224.1,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5092879 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 224.1,
            "unit": "ns/op",
            "extra": "5092879 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5092879 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5092879 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "distinct": true,
          "id": "60eaa32c4682db3e8aa1c36c42cdac62b31f42a2",
          "message": "feat(telemetry): send anonymous adoption ping via oss-telemetry\n\nThe server now sends one anonymous adoption ping at startup of the serve command. The ping carries the project name, the release version and a timestamp. Users can opt out with DO_NOT_TRACK, OSS_TELEMETRY_DISABLED or GOHOARDER_DISABLE_TELEMETRY. The README documents the opt-out.",
          "timestamp": "2026-12-23T16:30:21Z",
          "tree_id": "f82d4359694653ce700249d99a2796f8417008cb",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/60eaa32c4682db3e8aa1c36c42cdac62b31f42a2"
        },
        "date": 1798046126640,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 173.8,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "6329931 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 173.8,
            "unit": "ns/op",
            "extra": "6329931 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "6329931 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "6329931 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 309.4,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3887193 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 309.4,
            "unit": "ns/op",
            "extra": "3887193 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3887193 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3887193 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2414,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2414,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2364,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2364,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 125219,
            "unit": "ns/op\t    2842 B/op\t      41 allocs/op",
            "extra": "8185 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 125219,
            "unit": "ns/op",
            "extra": "8185 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2842,
            "unit": "B/op",
            "extra": "8185 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "8185 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 12756,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "88446 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 12756,
            "unit": "ns/op",
            "extra": "88446 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "88446 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "88446 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 42.05,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "27758955 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 42.05,
            "unit": "ns/op",
            "extra": "27758955 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "27758955 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "27758955 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 240,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4840392 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 240,
            "unit": "ns/op",
            "extra": "4840392 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4840392 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4840392 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "50aa7ffec802369de90129e4d9403dff51b645ae",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-24T03:28:40Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/50aa7ffec802369de90129e4d9403dff51b645ae"
        },
        "date": 1798084728135,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 150.8,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "8289866 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 150.8,
            "unit": "ns/op",
            "extra": "8289866 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "8289866 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "8289866 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 309.5,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3899653 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 309.5,
            "unit": "ns/op",
            "extra": "3899653 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3899653 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3899653 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2244,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2244,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2265,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2265,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 124680,
            "unit": "ns/op\t    2843 B/op\t      41 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 124680,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11789,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "104866 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11789,
            "unit": "ns/op",
            "extra": "104866 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "104866 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "104866 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 42.72,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "27347934 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 42.72,
            "unit": "ns/op",
            "extra": "27347934 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "27347934 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "27347934 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 228.5,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5202484 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 228.5,
            "unit": "ns/op",
            "extra": "5202484 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5202484 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5202484 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "de3b19c9c005809d57f37c3c5233bc0f5fd1900d",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-25T03:31:26Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/de3b19c9c005809d57f37c3c5233bc0f5fd1900d"
        },
        "date": 1798170970019,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 183.8,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "7849696 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 183.8,
            "unit": "ns/op",
            "extra": "7849696 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "7849696 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "7849696 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 341.6,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3517584 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 341.6,
            "unit": "ns/op",
            "extra": "3517584 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3517584 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3517584 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2146,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2146,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2285,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2285,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 117724,
            "unit": "ns/op\t    2843 B/op\t      41 allocs/op",
            "extra": "9946 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 117724,
            "unit": "ns/op",
            "extra": "9946 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "9946 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "9946 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11828,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "101439 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11828,
            "unit": "ns/op",
            "extra": "101439 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "101439 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "101439 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 42.84,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "27210248 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 42.84,
            "unit": "ns/op",
            "extra": "27210248 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "27210248 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "27210248 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 230,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5551866 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 230,
            "unit": "ns/op",
            "extra": "5551866 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5551866 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5551866 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "01c587596da5715dbd66e792c1df6377b187342a",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-26T03:29:55Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/01c587596da5715dbd66e792c1df6377b187342a"
        },
        "date": 1798257437282,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 135.8,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "8948925 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 135.8,
            "unit": "ns/op",
            "extra": "8948925 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "8948925 times\n8 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "8948925 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 338.2,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3466430 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 338.2,
            "unit": "ns/op",
            "extra": "3466430 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3466430 times\n8 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3466430 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2188,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2188,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.214,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.214,
            "unit": "ns/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 113348,
            "unit": "ns/op\t    2843 B/op\t      41 allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 113348,
            "unit": "ns/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "10000 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 11421,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "103893 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 11421,
            "unit": "ns/op",
            "extra": "103893 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "103893 times\n8 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "103893 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 44.64,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "28398584 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 44.64,
            "unit": "ns/op",
            "extra": "28398584 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "28398584 times\n8 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "28398584 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 243.7,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4687231 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 243.7,
            "unit": "ns/op",
            "extra": "4687231 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4687231 times\n8 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4687231 times\n8 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "7dcbec051a08d9d1e9f9c6c5e4553f476fdb613d",
          "message": "chore(deps): update dependency @fontsource/ibm-plex-mono to v6\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-28T03:26:14Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/7dcbec051a08d9d1e9f9c6c5e4553f476fdb613d"
        },
        "date": 1798429076854,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 139.3,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "7999723 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 139.3,
            "unit": "ns/op",
            "extra": "7999723 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "7999723 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "7999723 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 294.5,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4065282 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 294.5,
            "unit": "ns/op",
            "extra": "4065282 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4065282 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4065282 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2362,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2362,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2421,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2421,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 90723,
            "unit": "ns/op\t    2842 B/op\t      42 allocs/op",
            "extra": "13113 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 90723,
            "unit": "ns/op",
            "extra": "13113 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2842,
            "unit": "B/op",
            "extra": "13113 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "13113 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 7888,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "147210 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 7888,
            "unit": "ns/op",
            "extra": "147210 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "147210 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "147210 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 71.67,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "16762716 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 71.67,
            "unit": "ns/op",
            "extra": "16762716 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "16762716 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "16762716 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 195.7,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "6207162 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 195.7,
            "unit": "ns/op",
            "extra": "6207162 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "6207162 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "6207162 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "287217661+tozuo-home-cluster-eso[bot]@users.noreply.github.com",
            "name": "tozuo-home-cluster-eso[bot]",
            "username": "tozuo-home-cluster-eso[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "4476ed8a4441cef286b906b553ba2af2cf31e047",
          "message": "fix(frontend): follow minified imports in the library source list (#272)\n\nThe scheduled dependency update bumps `@perfect-design/ui` to 0.6.1 and\nthe frontend tests fail because `librarySources` parses the barrel with\nan import regex that only accepted `\\w+`, skipping the `$`-prefixed\nminified locals (`$s`, `$g`) that map to `FilterBar` and `TableRow`.\nAccept `$` in default import identifiers and regenerate the `@source`\nlines for the four directories now reached transitively.\n\nAlso synchronize the popularity fake in the pre-warming tests: the\nmanual and ticker cycles call `GetTopPackages` concurrently, so the\nunsynchronized `topLimit` write tripped the race detector.\n\nCo-authored-by: tozuo-home-cluster-eso[bot] <287217661+tozuo-home-cluster-eso[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-28T09:20:58Z",
          "tree_id": "33eda2aa0e93fb41af6fde448ff82eaa1c7bbb83",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/4476ed8a4441cef286b906b553ba2af2cf31e047"
        },
        "date": 1798450320423,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 145.2,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "9320665 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 145.2,
            "unit": "ns/op",
            "extra": "9320665 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "9320665 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "9320665 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 276.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4309197 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 276.9,
            "unit": "ns/op",
            "extra": "4309197 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4309197 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4309197 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2308,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2308,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2344,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2344,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 84471,
            "unit": "ns/op\t    2843 B/op\t      42 allocs/op",
            "extra": "13779 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 84471,
            "unit": "ns/op",
            "extra": "13779 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "13779 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "13779 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 7463,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "160981 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 7463,
            "unit": "ns/op",
            "extra": "160981 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "160981 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "160981 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.89,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17720186 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.89,
            "unit": "ns/op",
            "extra": "17720186 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17720186 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17720186 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 178.8,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "6554772 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 178.8,
            "unit": "ns/op",
            "extra": "6554772 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "6554772 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "6554772 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "10a7e120b2b1283e6a26f41620155c2afa188c38",
          "message": "fix(npm): cache packuments and version documents under distinct keys (#274)\n\nBoth /npm/<name> (the packument) and /npm/<name>/<version> (a single\nversion document) landed in the same cache slot (version \"metadata\"),\nso whichever was fetched first was served for both. A version document\nhas neither \"versions\" nor \"dist-tags\", so the next reader died with\n'Cannot read properties of undefined (reading integrity)' — exactly the\ngraphann/graphann-website Update dependencies failure (run\n52091643607), where corepack resolved pnpm 12.31.0 through the mirror.\n\nThe version document is cached as version \"metadata/<version>\" so it\nstays distinct from the packument and from the tarball (same version,\ndifferent payload).",
          "timestamp": "2026-12-28T09:21:38Z",
          "tree_id": "085fc1ad0a6211e693efc1e4aa8f87b9e6c39c7d",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/10a7e120b2b1283e6a26f41620155c2afa188c38"
        },
        "date": 1798450910465,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 279.6,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "4539321 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 279.6,
            "unit": "ns/op",
            "extra": "4539321 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "4539321 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "4539321 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 406.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "2928752 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 406.9,
            "unit": "ns/op",
            "extra": "2928752 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "2928752 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "2928752 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3146,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3146,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3407,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3407,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 126839,
            "unit": "ns/op\t    2842 B/op\t      41 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 126839,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2842,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9879,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "118447 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9879,
            "unit": "ns/op",
            "extra": "118447 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "118447 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "118447 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 69.2,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17269938 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 69.2,
            "unit": "ns/op",
            "extra": "17269938 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17269938 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17269938 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 329.5,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3618147 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 329.5,
            "unit": "ns/op",
            "extra": "3618147 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3618147 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3618147 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "cebc2d40e83884496d944f71103aa839ff122089",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-29T03:27:39Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/cebc2d40e83884496d944f71103aa839ff122089"
        },
        "date": 1798515837233,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 243.7,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "5088513 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 243.7,
            "unit": "ns/op",
            "extra": "5088513 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "5088513 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "5088513 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 395.1,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3037848 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 395.1,
            "unit": "ns/op",
            "extra": "3037848 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3037848 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3037848 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3125,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3125,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3155,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3155,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 127710,
            "unit": "ns/op\t    2843 B/op\t      41 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 127710,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 10155,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "115956 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 10155,
            "unit": "ns/op",
            "extra": "115956 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "115956 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "115956 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.23,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17587539 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.23,
            "unit": "ns/op",
            "extra": "17587539 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17587539 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17587539 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 330.3,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3623664 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 330.3,
            "unit": "ns/op",
            "extra": "3623664 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3623664 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3623664 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "distinct": true,
          "id": "bc5df705617ed3bbc9a6b1babd7f36fa8a998701",
          "message": "test(scanner): stop the refresh loop before the next test starts\n\nThe tests allowed two seconds for the loop to stop, and did not stop it after a failure. On a busy machine the loop outlived its test and called the fake scanner of the next test.\n\nThe cleanup now stops the loop in all cases and waits for the update that runs.",
          "timestamp": "2026-12-29T05:12:18Z",
          "tree_id": "fd5f15a8b614749ed196c819cfcc4f3be114c7c9",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/bc5df705617ed3bbc9a6b1babd7f36fa8a998701"
        },
        "date": 1798537932391,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 148.3,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "8473786 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 148.3,
            "unit": "ns/op",
            "extra": "8473786 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "8473786 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "8473786 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 299.8,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4123615 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 299.8,
            "unit": "ns/op",
            "extra": "4123615 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4123615 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4123615 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2328,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2328,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2344,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2344,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 89323,
            "unit": "ns/op\t    2843 B/op\t      42 allocs/op",
            "extra": "13376 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 89323,
            "unit": "ns/op",
            "extra": "13376 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "13376 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "13376 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 7711,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "154839 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 7711,
            "unit": "ns/op",
            "extra": "154839 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "154839 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "154839 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.39,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17676990 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.39,
            "unit": "ns/op",
            "extra": "17676990 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17676990 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17676990 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 190.6,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "6489391 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 190.6,
            "unit": "ns/op",
            "extra": "6489391 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "6489391 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "6489391 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "85b58a65b5d511a759f13acb52cef142b709ba74",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-30T03:24:34Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/85b58a65b5d511a759f13acb52cef142b709ba74"
        },
        "date": 1798602125371,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 189.6,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "6289348 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 189.6,
            "unit": "ns/op",
            "extra": "6289348 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "6289348 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "6289348 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 378,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3183837 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 378,
            "unit": "ns/op",
            "extra": "3183837 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3183837 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3183837 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2739,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2739,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2733,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2733,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 94834,
            "unit": "ns/op\t    2843 B/op\t      42 allocs/op",
            "extra": "12721 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 94834,
            "unit": "ns/op",
            "extra": "12721 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "12721 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "12721 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9395,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "124185 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9395,
            "unit": "ns/op",
            "extra": "124185 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "124185 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "124185 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 52.37,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "22869762 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 52.37,
            "unit": "ns/op",
            "extra": "22869762 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "22869762 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "22869762 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 245.5,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4864990 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 245.5,
            "unit": "ns/op",
            "extra": "4864990 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4864990 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4864990 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "lukasz@raczylo.com",
            "name": "Lukasz Raczylo",
            "username": "lukaszraczylo"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "149ddb2063813d1c5f31166e7891042dce1787b0",
          "message": "fix(pypi): return the suffix check directly in isAllowedPyPIHost (#277)\n\nstaticcheck S1008 flags the if/return-true/return-false shape once the\ncomment above it is gone (2b4cecc). Return strings.HasSuffix directly and\nkeep the subdomain rule as a comment.",
          "timestamp": "2026-12-30T07:25:05Z",
          "tree_id": "aa451037bb9a27e36a17d5fb245103f9890a4014",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/149ddb2063813d1c5f31166e7891042dce1787b0"
        },
        "date": 1798616240810,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 253.1,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "4741768 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 253.1,
            "unit": "ns/op",
            "extra": "4741768 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "4741768 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "4741768 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 400.9,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "2986993 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 400.9,
            "unit": "ns/op",
            "extra": "2986993 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "2986993 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "2986993 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3174,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3174,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.3125,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.3125,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 125175,
            "unit": "ns/op\t    2842 B/op\t      41 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 125175,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2842,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 41,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 10628,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "119166 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 10628,
            "unit": "ns/op",
            "extra": "119166 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "119166 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "119166 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 68.19,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17421867 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 68.19,
            "unit": "ns/op",
            "extra": "17421867 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17421867 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17421867 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 333,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "3670078 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 333,
            "unit": "ns/op",
            "extra": "3670078 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "3670078 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "3670078 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "83c04093fcda13fa5cb7a6ff360e3ba2cfb7c793",
          "message": "chore(deps): update dependency @fontsource/ibm-plex-sans to v6\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2026-12-31T03:27:41Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/83c04093fcda13fa5cb7a6ff360e3ba2cfb7c793"
        },
        "date": 1798688572923,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 193.3,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "5708724 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 193.3,
            "unit": "ns/op",
            "extra": "5708724 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "5708724 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "5708724 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 376.7,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "3185814 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 376.7,
            "unit": "ns/op",
            "extra": "3185814 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "3185814 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "3185814 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.276,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.276,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2736,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2736,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 93119,
            "unit": "ns/op\t    2844 B/op\t      42 allocs/op",
            "extra": "12882 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 93119,
            "unit": "ns/op",
            "extra": "12882 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2844,
            "unit": "B/op",
            "extra": "12882 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "12882 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 9249,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "121623 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 9249,
            "unit": "ns/op",
            "extra": "121623 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "121623 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "121623 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 52.33,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "22763848 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 52.33,
            "unit": "ns/op",
            "extra": "22763848 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "22763848 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "22763848 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 246.2,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "4908650 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 246.2,
            "unit": "ns/op",
            "extra": "4908650 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "4908650 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "4908650 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "0269bdd1f7ed9242a60abea98e914daa66159501",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2027-01-01T03:22:49Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/0269bdd1f7ed9242a60abea98e914daa66159501"
        },
        "date": 1798774686442,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 221.8,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "5313646 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 221.8,
            "unit": "ns/op",
            "extra": "5313646 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "5313646 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "5313646 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 235.4,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "5063246 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 235.4,
            "unit": "ns/op",
            "extra": "5063246 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "5063246 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "5063246 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.1556,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.1556,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.1588,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.1588,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 40638,
            "unit": "ns/op\t    2843 B/op\t      42 allocs/op",
            "extra": "29702 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 40638,
            "unit": "ns/op",
            "extra": "29702 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "29702 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "29702 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 3919,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "291897 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 3919,
            "unit": "ns/op",
            "extra": "291897 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "291897 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "291897 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 53.72,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "20827408 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 53.72,
            "unit": "ns/op",
            "extra": "20827408 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "20827408 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "20827408 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 237,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "5088456 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 237,
            "unit": "ns/op",
            "extra": "5088456 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "5088456 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "5088456 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "github-actions[bot]",
            "username": "github-actions[bot]",
            "email": "41898282+github-actions[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "4c3d40690c8a6c7a70b1ab4f3e7d4b0cfb9f0056",
          "message": "chore(deps): update dependencies\n\nAutomated dependency update. All tests passed.",
          "timestamp": "2027-01-02T03:22:53Z",
          "url": "https://github.com/lukaszraczylo/gohoarder/commit/4c3d40690c8a6c7a70b1ab4f3e7d4b0cfb9f0056"
        },
        "date": 1798860927664,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 131.8,
            "unit": "ns/op\t    1408 B/op\t       1 allocs/op",
            "extra": "8693640 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 131.8,
            "unit": "ns/op",
            "extra": "8693640 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 1408,
            "unit": "B/op",
            "extra": "8693640 times\n4 procs"
          },
          {
            "name": "BenchmarkDefault (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 1,
            "unit": "allocs/op",
            "extra": "8693640 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config)",
            "value": 276.3,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "4267299 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - ns/op",
            "value": 276.3,
            "unit": "ns/op",
            "extra": "4267299 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "4267299 times\n4 procs"
          },
          {
            "name": "BenchmarkValidate (github.com/lukaszraczylo/gohoarder/pkg/config) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "4267299 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2233,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2233,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewError (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors)",
            "value": 0.2244,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - ns/op",
            "value": 0.2244,
            "unit": "ns/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkNewErrorWithDetails (github.com/lukaszraczylo/gohoarder/pkg/errors) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "1000000000 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 82389,
            "unit": "ns/op\t    2843 B/op\t      42 allocs/op",
            "extra": "14377 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 82389,
            "unit": "ns/op",
            "extra": "14377 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2843,
            "unit": "B/op",
            "extra": "14377 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemPut (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 42,
            "unit": "allocs/op",
            "extra": "14377 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem)",
            "value": 7319,
            "unit": "ns/op\t    2376 B/op\t       8 allocs/op",
            "extra": "158712 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - ns/op",
            "value": 7319,
            "unit": "ns/op",
            "extra": "158712 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - B/op",
            "value": 2376,
            "unit": "B/op",
            "extra": "158712 times\n4 procs"
          },
          {
            "name": "BenchmarkFilesystemGet (github.com/lukaszraczylo/gohoarder/pkg/storage/filesystem) - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "158712 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 67.77,
            "unit": "ns/op\t       0 B/op\t       0 allocs/op",
            "extra": "17793374 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 67.77,
            "unit": "ns/op",
            "extra": "17793374 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 0,
            "unit": "B/op",
            "extra": "17793374 times\n4 procs"
          },
          {
            "name": "BenchmarkNew (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 0,
            "unit": "allocs/op",
            "extra": "17793374 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid)",
            "value": 177,
            "unit": "ns/op\t     184 B/op\t       7 allocs/op",
            "extra": "6796070 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - ns/op",
            "value": 177,
            "unit": "ns/op",
            "extra": "6796070 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - B/op",
            "value": 184,
            "unit": "B/op",
            "extra": "6796070 times\n4 procs"
          },
          {
            "name": "BenchmarkString (github.com/lukaszraczylo/gohoarder/pkg/uuid) - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "6796070 times\n4 procs"
          }
        ]
      }
    ]
  }
}