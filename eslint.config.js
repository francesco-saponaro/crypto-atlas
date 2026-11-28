import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["**/dist/**", "**/node_modules/**", "**/coverage/**"] },
  js.configs.recommended,
  ...tseslint.configs.strict,
  {
    rules: {
      // Never silence the type checker with `any`: say what the value is, or use `unknown` and check it.
      "@typescript-eslint/no-explicit-any": "error",
      // A forgotten console.log can leak data into logs.
      "no-console": "error",
    },
  },
);
