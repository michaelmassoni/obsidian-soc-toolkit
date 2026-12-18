// Runs the tests in tests/: `npm test`
// Each test file is bundled with esbuild into a temporary folder, then run with Node's test runner.
import esbuild from "esbuild";
import { spawnSync } from "child_process";
import { mkdtempSync, readdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const entryPoints = readdirSync("tests").filter(file => file.endsWith(".test.ts")).map(file => join("tests", file));
const outdir = mkdtempSync(join(tmpdir(), "soc-toolkit-tests-"));

try {
    await esbuild.build({
        entryPoints,
        bundle: true,
        platform: "node",
        format: "esm",
        outdir,
        outExtension: { ".js": ".mjs" },
        logLevel: "warning",
    });
    const files = readdirSync(outdir).map(file => join(outdir, file));
    const result = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit" });
    process.exitCode = result.status ?? 1;
} finally {
    rmSync(outdir, { recursive: true, force: true });
}
