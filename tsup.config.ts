import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts", "src/cli.ts", "src/mcp-bin.ts"],
  format: ["esm"],
  target: "node20",
  outDir: "dist",
  clean: true,
  sourcemap: true,
  noExternal: [/^@lidless-labs\/effect-operator-kit(?:\/|$)/, /^effect$/],
  dts: true,
  banner: {
    js: "#!/usr/bin/env node",
  },
});
