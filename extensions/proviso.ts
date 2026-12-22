import { existsSync } from "node:fs";
import { join } from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

const PROVISO_BIN = process.env.PROVISO_BIN || "proviso";

const LOCKFILE_CANDIDATES = [
  "uv.lock",
  "requirements.txt",
  "poetry.lock",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "Cargo.lock",
];

function findLockfile(cwd: string): string | null {
  for (const name of LOCKFILE_CANDIDATES) {
    if (existsSync(join(cwd, name))) return name;
  }
  return null;
}

export default function provisoExtension(pi: ExtensionAPI) {
  async function runProviso(args: string[], ctx: ExtensionContext, timeout = 30_000) {
    return pi.exec(PROVISO_BIN, args, { cwd: ctx.cwd, timeout });
  }

  // 1. /proviso-audit [lockfile] — supply-chain OSV check without burning an LLM turn
  pi.registerCommand("proviso-audit", {
    description: "Run proviso OSV vulnerability audit on the repo lockfile (usage: /proviso-audit [lockfile])",
    handler: async (args, ctx) => {
      const lockfile = args.trim() || findLockfile(ctx.cwd);
      if (!lockfile) {
        ctx.ui.notify(
          `No lockfile found in ${ctx.cwd}. Pass a path explicitly: /proviso-audit <path>`,
          "warning"
        );
        return;
      }

      ctx.ui.notify(`Running proviso osv --lockfile ${lockfile}...`, "info");
      const res = await runProviso(["osv", "--lockfile", lockfile, "--exit-zero"], ctx, 60_000);
      if (res.code !== 0) {
        ctx.ui.notify(`proviso osv failed (exit ${res.code}): ${res.stderr.trim() || res.stdout.trim()}`, "error");
        return;
      }

      const output = res.stdout.trim();
      ctx.ui.notify(output.slice(0, 1500) || "proviso osv completed with no output.", "info");
    },
  });

  // 2. /proviso-cite <url> [grep] — verbatim SHA-256-anchored extraction into session context
  pi.registerCommand("proviso-cite", {
    description: "Extract verbatim SHA-256-cited text from a URL into session context (usage: /proviso-cite <url> [grep])",
    handler: async (args, ctx) => {
      const trimmed = args.trim();
      if (!trimmed) {
        ctx.ui.notify("Usage: /proviso-cite <url> [grep phrase]", "warning");
        return;
      }

      const firstSpace = trimmed.indexOf(" ");
      const url = firstSpace === -1 ? trimmed : trimmed.slice(0, firstSpace);
      const grep = firstSpace === -1 ? "" : trimmed.slice(firstSpace + 1).trim();

      const cmdArgs = ["extract", url, "--cite", "--exit-zero"];
      if (grep) cmdArgs.push("--grep", grep);

      ctx.ui.notify(`Extracting verbatim citation from ${url}...`, "info");
      const res = await runProviso(cmdArgs, ctx, 45_000);
      if (res.code !== 0) {
        ctx.ui.notify(`proviso extract failed (exit ${res.code}): ${res.stderr.trim() || res.stdout.trim()}`, "error");
        return;
      }

      const excerpt = res.stdout.trim();
      pi.sendMessage({
        customType: "proviso-citation",
        content: `Verbatim Proviso citation from ${url}${grep ? ` (grep: "${grep}")` : ""}:\n\n${excerpt}`,
        display: false,
      });
      ctx.ui.notify(`Injected verbatim Proviso citation from ${url} into session context.`, "info");
    },
  });

  // 3. /proviso-gates — inspect or cancel pending AwaitingHuman / Held gates inside Pi
  pi.registerCommand("proviso-gates", {
    description: "List and manage pending Proviso AwaitingHuman / Held gates",
    handler: async (_args, ctx) => {
      const listRes = await runProviso(["gate", "list", "--json", "--exit-zero"], ctx, 10_000);
      if (listRes.code !== 0) {
        ctx.ui.notify(`proviso gate list failed: ${listRes.stderr.trim() || listRes.stdout.trim()}`, "error");
        return;
      }

      let gates: Array<{ token?: string; resume_token?: string; kind?: string; reason?: string; target?: string }> = [];
      try {
        const parsed = JSON.parse(listRes.stdout);
        gates = Array.isArray(parsed) ? parsed : (parsed.gates ?? parsed.items ?? []);
      } catch {
        ctx.ui.notify("Could not parse `proviso gate list --json` output.", "error");
        return;
      }

      if (gates.length === 0) {
        ctx.ui.notify("No pending Proviso gates.", "info");
        return;
      }

      const options = gates.map((g) => {
        const token = g.resume_token ?? g.token ?? "unknown";
        const kind = g.kind ? `[${g.kind}] ` : "";
        return `${token} — ${kind}${g.target ?? g.reason ?? ""}`.trim();
      });

      const picked = await ctx.ui.select("Select a pending Proviso gate:", options);
      if (!picked) return;
      const token = picked.split(" — ")[0].trim();

      const action = await ctx.ui.select(`Action for gate ${token}:`, [
        "Inspect details",
        "Cancel gate",
        "Close",
      ]);
      if (!action || action === "Close") return;

      if (action === "Inspect details") {
        const getRes = await runProviso(["gate", "get", token, "--exit-zero"], ctx, 10_000);
        ctx.ui.notify(
          `${getRes.stdout.trim() || getRes.stderr.trim()}\n\nTo approve/review interactively, run: !proviso gate review ${token}`,
          "info"
        );
      } else if (action === "Cancel gate") {
        const ok = await ctx.ui.confirm("Cancel Proviso Gate", `Cancel gate ${token}?`);
        if (!ok) return;
        const cancelRes = await runProviso(["gate", "cancel", token, "--exit-zero"], ctx, 10_000);
        if (cancelRes.code === 0) {
          ctx.ui.notify(`Cancelled Proviso gate ${token}.`, "info");
        } else {
          ctx.ui.notify(`Failed to cancel gate ${token}: ${cancelRes.stderr.trim()}`, "error");
        }
      }
    },
  });
}
