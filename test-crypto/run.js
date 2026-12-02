/* eslint-env node */
// Node >= 18 exposes a global fetch, which makes the Emscripten loader inside
// argon2-browser try to fetch() its .wasm from a file path. Browsers are not
// affected; this only lets the test run under Node.
delete global.fetch;
require("./out/enc.js");
require("./out/e2e.js");
require("./out/settings.js");
