#!/usr/bin/env bash
set -euo pipefail
test "$GITHUB_REF" = refs/heads/main
test "$GITHUB_REPOSITORY" = absolutejs/attest
test "$GITHUB_SHA" = "$(git rev-parse HEAD)"
export TREE=$(git rev-parse HEAD^{tree})
work=$(mktemp -d)
curl -fsSL --retry 3 https://github.com/sigstore/cosign/releases/download/v3.1.2/cosign-linux-amd64 -o "$work/cosign"
echo "f7622ed3cf22e55e1ae6377c080979ff77a22da9981c11df222a2e444991e7cf  $work/cosign" | sha256sum -c
chmod +x "$work/cosign"
export PATH="$work:$PATH"
docker run -d --name fixture-registry -p 127.0.0.1:5000:5000 registry:2.8.3@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373
trap 'docker rm -f fixture-registry' EXIT
mkdir "$work/context"
export SAMPLE="$work/context/sample"
printf 'Attest synthetic test %s-%s\n' "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" > "$SAMPLE"
printf 'FROM scratch\nCOPY sample /sample\n' > "$work/context/Dockerfile"
tag=localhost:5000/absolutejs/fixture:run
docker build --provenance=false -t "$tag" "$work/context"
docker push "$tag"
IMAGE=$(docker image inspect "$tag" --format '{{index .RepoDigests 0}}')
export IMAGE
cat > "$work/sbom.json" <<EOF
{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"fixture","documentNamespace":"https://github.com/absolutejs/attest/actions/runs/$GITHUB_RUN_ID","creationInfo":{"creators":["Tool: attest-fixture"],"created":"$(date -u +%FT%TZ)"}}
EOF
bun src/cli.ts sign-blobs "$SAMPLE"
bun src/cli.ts provenance "$work/provenance.json"
bun src/cli.ts publish-image "$IMAGE" "$work/provenance.json" "$work/sbom.json" "$work/references.json"
unset ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL
bun install --frozen-lockfile --ignore-scripts
bun tests/fixture.ts
