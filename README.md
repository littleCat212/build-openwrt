# RustWRT public build runner
Build engine for anonymous requests from https://rustwrt-firmware-selector.pages.dev/. Request parameters are retrieved privately. No firmware, request credentials, or build logs are published as GitHub artifacts. Only maintainers can dispatch the runner; anyone can submit through the selector. Signed upstream and RustWRT feeds are verified.
The runner uses a dedicated BUILD_RUNNER_SECRET; never commit it.
