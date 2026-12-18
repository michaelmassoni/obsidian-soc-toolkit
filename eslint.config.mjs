// Obsidian's review rules, as run by the community plugin scanner: `npm run lint`
import { defineConfig, globalIgnores } from "eslint/config";
import obsidianmd from "eslint-plugin-obsidianmd";

export default defineConfig([
    // Build output, Node scripts and tests, which aren't plugin code (the scanner skips them too)
    globalIgnores(["node_modules", "main.js", "esbuild.config.mjs", "version-bump.mjs", "scripts", "tests"]),
    ...obsidianmd.configs.recommended,
    {
        languageOptions: {
            parserOptions: {
                projectService: {
                    allowDefaultProject: ["eslint.config.mjs"],
                },
                tsconfigRootDir: import.meta.dirname,
            },
        },
    },
    {
        files: ["**/*.ts"],
        rules: {
            // The provider APIs' JSON responses are untyped. The scanner treats these as
            // advisory at most, so keep them visible without failing the lint.
            "@typescript-eslint/no-unsafe-assignment": "warn",
            "@typescript-eslint/no-unsafe-member-access": "warn",
            "@typescript-eslint/no-unsafe-argument": "warn",
            "@typescript-eslint/no-unsafe-call": "warn",
            "@typescript-eslint/no-unsafe-return": "warn",
        },
    },
]);
