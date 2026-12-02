// Bundles the crypto tests for Node so they run against the real TypeScript
// sources (including the real Argon2 wasm and @noble/ciphers).
const path = require("path");

module.exports = {
  mode: "development",
  devtool: false,
  target: "node",
  entry: {
    enc: "./test-crypto/enc-test.ts",
    e2e: "./test-crypto/argon-e2e.ts",
    settings: "./test-crypto/settings-test.ts",
  },
  externals: { "argon2-browser": "commonjs argon2-browser" },
  output: { path: path.resolve(__dirname, "out"), filename: "[name].js" },
  resolve: { extensions: [".ts", ".js"] },
  module: {
    rules: [
      {
        test: /\.ts$/,
        loader: "ts-loader",
        options: { transpileOnly: true },
      },
    ],
  },
  performance: { hints: false },
};
