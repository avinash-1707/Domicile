import type { APIRoute } from "astro";
import readme from "../../../README.md?raw";

const repo = "https://github.com/avinash-1707/domicile";

// The Markdown copy of the site is the README itself, imported at build time so the two never drift.
// The HTML header (logo, banner, badges) is replaced by a plain title, and relative links point at GitHub.
export const GET: APIRoute = () => {
  const start = readme.indexOf("\n## ");
  if (start < 0) throw new Error("README.md has no ## heading to start the Markdown copy from");
  const body = readme
    .slice(start + 1)
    .replace(/\]\((?!https?:|#|mailto:)([^)]+)\)/g, `](${repo}/blob/main/$1)`);
  const head = [
    "# domicile",
    "",
    "> Give your VPS agents a home-network exit. domicile sends the domains you choose through your own residential connection and checks what sites see on the other end. Free and open source (Apache-2.0), Linux and macOS.",
    "",
    `Source: ${repo} · Site: https://domicile.avnsh.me · Index for agents: https://domicile.avnsh.me/llms.txt`,
    "",
    "",
  ].join("\n");
  return new Response(head + body, { headers: { "Content-Type": "text/markdown; charset=utf-8" } });
};
