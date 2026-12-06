# Sourced before every cargo invocation in the image build.
# When the GitHub Actions cache credentials are mounted as build secrets, sccache stores its
# objects in the Actions cache so they outlive the runner; otherwise it keeps its local dir.
if [ -s /run/secrets/actions_runtime_token ] && [ -s /run/secrets/actions_results_url ]; then
    ACTIONS_RUNTIME_TOKEN="$(cat /run/secrets/actions_runtime_token)"
    ACTIONS_RESULTS_URL="$(cat /run/secrets/actions_results_url)"
    ACTIONS_CACHE_SERVICE_V2=on
    SCCACHE_GHA_ENABLED=true
    SCCACHE_GHA_VERSION=veleta-sccache-v1
    export ACTIONS_RUNTIME_TOKEN ACTIONS_RESULTS_URL ACTIONS_CACHE_SERVICE_V2 SCCACHE_GHA_ENABLED SCCACHE_GHA_VERSION
fi
