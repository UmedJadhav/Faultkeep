import {
  Activity,
  Box,
  GitBranch,
  LayoutDashboard,
  Server,
} from "lucide-react";
export type Page =
  "overview" | "assets" | "processes" | "plugins" | "observability";
export type Selection = {
  asset: string;
  tab?: string;
  process?: string;
  plugin?: string;
};
export const nav = [
  ["overview", "Overview", LayoutDashboard],
  ["assets", "Assets", Server],
  ["processes", "Processes", GitBranch],
  ["plugins", "Plugins", Box],
  ["observability", "Observability", Activity],
] as const;
export const labels: Record<Page, string> = {
  overview: "Fleet overview",
  assets: "Asset inventory",
  processes: "Owned processes",
  plugins: "Plugin inventory",
  observability: "Observability",
};
export const link = (
  a: string,
  tab = "overview",
  entity?: { process?: string; plugin?: string },
) =>
  `#assets/${encodeURIComponent(a)}/${tab}${entity?.process ? `/process/${encodeURIComponent(entity.process)}` : entity?.plugin ? `/plugin/${encodeURIComponent(entity.plugin)}` : ""}`;
export function route(): { page: Page; selection?: Selection } {
  try {
    const parts = location.hash.slice(1).split("/").map(decodeURIComponent);
    const page = nav.some((n) => n[0] === parts[0])
      ? (parts[0] as Page)
      : "overview";
    return {
      page,
      selection:
        page === "assets" && parts[1]
          ? {
              asset: parts[1],
              tab: parts[2] || "overview",
              process: parts[3] === "process" ? parts[4] : undefined,
              plugin: parts[3] === "plugin" ? parts[4] : undefined,
            }
          : undefined,
    };
  } catch {
    return { page: "overview" };
  }
}
