#!/bin/sh
# TPS deploy: publish the checked-out commit to GitHub's master and, when Cargo.toml names a
# version that has no tag there yet, tag it - which is what starts the release workflow.
set -eu

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)
tag="v$version"

if [ -n "$(git ls-remote origin "refs/tags/$tag")" ]; then
    echo "$tag is already released; pushing master only"
    git push origin HEAD:refs/heads/master
    exit 0
fi

grep -q "($version):" README.md || { echo "README.md has no changelog entry for $version" >&2; exit 1; }
git tag "$tag"
git push --atomic origin HEAD:refs/heads/master "refs/tags/$tag"
echo "Pushed $tag: https://github.com/vanviegen/webcentral/actions"
