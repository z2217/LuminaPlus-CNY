export function routeTags(raw: string) {
  const routes: Record<number, string[]> = {};
  const tags = (raw || "").split(/[;,；，]/).filter(tag => {
    const m = tag.trim().match(/^(电信|联通|移动|CT|CU|CM)[:：]([^/]{1,16})\/([^/]{1,16})$/i);
    if (!m) return true;
    const key = ["电信","联通","移动","CT","CU","CM"].indexOf(m[1].toUpperCase()) % 3 + 1;
    routes[key] = m.slice(2).map(s => s.trim() || "—");
    return false;
  }).join(",");
  return {routes, tags};
}
