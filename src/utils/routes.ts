const names = new Set(["163","CN2","4837","9929","CMI","CMIN2","9808"]);
export function routeNames(data: unknown, id: string, now: number) {
  const routes: Record<number,string[]> = {};
  if (!data || typeof data !== "object") return routes;
  const row = (data as Record<string,unknown>)[id];
  if (!row || typeof row !== "object") return routes;
  for (const key of [1,2,3]) {
    const pair = (row as Record<number,unknown>)[key];
    if (!Array.isArray(pair)) continue;
    const labels = [pair[0], pair[1]].map(item =>
      item && typeof item.at === "number" && item.at > 0 && now >= item.at &&
      names.has(item.name) ? String(item.name) : "");
    if (labels.some(Boolean)) routes[key] = labels;
  }
  return routes;
}
export function routeUrl() {
  const value=document.querySelector<HTMLMetaElement>('meta[name="cfsm-routes"]')?.content;
  if (!value) {
    return ["status.zhjt2217.com", "cf-server-monitor.zhjt2217.workers.dev"].includes(location.hostname)
      ? "https://raw.githubusercontent.com/z2217/LuminaPlus-CNY/routes/routes.json" : "";
  }
  try {
    const url=new URL(value,location.origin);
    return url.protocol==="https:" ? url.href : "";
  } catch {return "";}
}

