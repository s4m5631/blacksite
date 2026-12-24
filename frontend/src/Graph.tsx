import cytoscape from "cytoscape";
import { useEffect, useRef } from "react";
import type { Json } from "./api";
import { SEV_COLOR } from "./colors";

/** Cytoscape.js graph. `elements` are plain {data:{...}} objects; clicking a node/edge reports its data. */
export default function Graph({ nodes, edges, layout, height = 460, onSelect, label }: { nodes: Json[]; edges: Json[]; layout: "topology" | "attack";
  height?: number; onSelect?: (d: Json | null, kind: "node" | "edge" | null) => void; label: string }) {
  const el = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!el.current) return;
    const elements = [
      ...nodes.map((n) => ({ data: { ...n } })),
      ...edges.map((e) => ({ data: { ...e }, classes: [e.status === "potential" ? "potential" : "", e.on_path ? "onpath" : "", e.structural ? "structural" : ""].join(" ") })),
    ];
    const cy = cytoscape({
      container: el.current, elements, wheelSensitivity: 0.3,
      style: [
        { selector: "node", style: { label: "data(label)", color: "#c9d1c9", "font-size": 9, "font-family": "JetBrains Mono, monospace", "text-valign": "bottom",
          "text-margin-y": 4, "text-wrap": "wrap", "text-max-width": "84px", "background-color": "#6b8f4e", width: 22, height: 22, "border-width": 1, "border-color": "#252b25" } },
        { selector: 'node[type = "entry"]', style: { "background-color": "#d1493f", shape: "diamond", width: 30, height: 30 } },
        { selector: 'node[type = "subnet"]', style: { "background-color": "#252b25", shape: "round-rectangle", width: 60, height: 20, "border-color": "#6b8f4e" } },
        { selector: 'node[type = "host"], node[type = "asset"]', style: { "background-color": "#6b8f4e", shape: "round-rectangle", width: 34, height: 24 } },
        { selector: 'node[type = "service"]', style: { "background-color": "#7b857b", shape: "ellipse", width: 14, height: 14, "font-size": 8 } },
        { selector: 'node[type = "finding"]', style: { "background-color": "#d9a441", shape: "triangle", width: 20, height: 20 } },
        { selector: 'node[type = "identity"]', style: { "background-color": "#5b8bd9", shape: "hexagon", width: 22, height: 22 } },
        ...Object.entries(SEV_COLOR).map(([sev, c]) => ({ selector: `node[severity = "${sev}"]`, style: { "border-color": c, "border-width": 3 } })),
        { selector: "edge", style: { width: 1.2, "line-color": "#6b8f4e", "target-arrow-color": "#6b8f4e", "target-arrow-shape": "triangle", "curve-style": "bezier", "arrow-scale": 0.8 } },
        { selector: "edge.potential", style: { "line-style": "dashed", "line-color": "#d9a441", "target-arrow-color": "#d9a441" } },
        { selector: "edge.structural", style: { opacity: 0.35, "line-style": "dotted" } },
        { selector: "edge.onpath", style: { width: 3.2, opacity: 1 } },
        { selector: ":selected", style: { "overlay-color": "#8fb56a", "overlay-opacity": 0.25 } },
      ],
      layout: layout === "attack"
        ? { name: "breadthfirst", roots: "#attacker", directed: true, spacingFactor: 1.7, padding: 30, avoidOverlap: true } as cytoscape.LayoutOptions
        : { name: "cose", animate: false, padding: 20, nodeRepulsion: () => 9000 } as cytoscape.LayoutOptions,
    });
    cy.on("tap", "node", (ev) => onSelect?.(ev.target.data(), "node"));
    cy.on("tap", "edge", (ev) => onSelect?.(ev.target.data(), "edge"));
    cy.on("tap", (ev) => { if (ev.target === cy) onSelect?.(null, null); });
    return () => cy.destroy();
  }, [nodes, edges, layout]);   // eslint-disable-line react-hooks/exhaustive-deps
  return <div ref={el} role="img" aria-label={label} className="panel w-full" style={{ height }} />;
}
