#!/bin/bash
# Prints the dependency lock file entry (.terraform.lock.hcl) of a release,
# with the hashes of the packages for all platforms.
#
# Usage: lock-hashes.sh <version> <directory with the zip files>
set -euo pipefail

version=$1
dir=$2
name=terraform-provider-iamencode

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# zh: is the SHA-256 of the zip file. h1: is the Go dirhash "Hash1" of its
# contents: the SHA-256 of the sorted "<SHA-256>  <path>" lines of all files.
# cf. https://developer.hashicorp.com/terraform/language/files/dependency-lock
for zip in "$dir/${name}_${version}"_*.zip; do
  [ -f "$zip" ] || { echo "no zip files for $version in $dir" >&2; exit 1; }
  contents=$work/$(basename "$zip" .zip)
  mkdir "$contents"
  unzip -q "$zip" -d "$contents"
  h1=$(cd "$contents" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | tr '\n' '\0' | xargs -0 shasum -a 256 |
    openssl dgst -sha256 -binary | base64)
  echo "h1:$h1" >> "$work/hashes"
  echo "zh:$(shasum -a 256 < "$zip" | cut -d' ' -f1)" >> "$work/hashes"
done

cat <<HCL
provider "registry.terraform.io/winebarrel/iamencode" {
  version = "$version"
  hashes = [
$(LC_ALL=C sort -u "$work/hashes" | sed 's/.*/    "&",/')
  ]
}
HCL
