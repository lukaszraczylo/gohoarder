#!/bin/bash
set -e

# Prints a semantic version from git tags and commits.
#
# Usage:
#   ./script/generate-version.sh
#
# Environment variables (optional):
#   VERSION_PREFIX - Prefix for version tags (default: v)
#   FALLBACK_VERSION - Version to use if no tags found (default: 0.0.0)

VERSION_PREFIX="${VERSION_PREFIX:-v}"
FALLBACK_VERSION="${FALLBACK_VERSION:-0.0.0}"

if git describe --tags --abbrev=0 2>/dev/null >/dev/null; then
    LATEST_TAG=$(git describe --tags --abbrev=0 2>/dev/null)

    VERSION="${LATEST_TAG#$VERSION_PREFIX}"

    COMMITS_SINCE_TAG=$(git rev-list ${LATEST_TAG}..HEAD --count 2>/dev/null || echo "0")

    COMMIT_HASH=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")

    if [ "$COMMITS_SINCE_TAG" != "0" ]; then
        # Commits after a tag make a pre-release of the next patch version.
        IFS='.' read -r MAJOR MINOR PATCH <<< "$VERSION"

        NEXT_PATCH=$((PATCH + 1))

        VERSION="${MAJOR}.${MINOR}.${NEXT_PATCH}-dev.${COMMITS_SINCE_TAG}+${COMMIT_HASH}"
    fi
else
    COMMIT_HASH=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")
    COMMIT_COUNT=$(git rev-list --count HEAD 2>/dev/null || echo "0")
    VERSION="${FALLBACK_VERSION}-dev.${COMMIT_COUNT}+${COMMIT_HASH}"
fi

if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
    VERSION="${VERSION}-dirty"
fi

echo "$VERSION"
