import { useEffect, useMemo, useState } from "react";
import { ChevronLeft, ChevronRight, GitBranch, Maximize2, Minimize2, RotateCcw, X, ZoomIn, ZoomOut } from "lucide-react";
import type { Gap1CandidateRecord, Gap2TraceEvent } from "../types/platform";

interface Gap2DecisionDagProps {
  candidates: Gap1CandidateRecord[];
  trace: Gap2TraceEvent[];
  pivotThreshold: number;
  algorithmLabel?: string;
  selectedCandidateId: string | null;
  onSelectCandidateId: (id: string | null) => void;
}

type DagFilterMode = "all" | "found" | "pivots";

interface DagNode {
  id: string;
  rank: number;
  label: string;
  location: string;
  state: "PENDING" | "ATTEMPTING" | "VALIDATED" | "ABANDONED" | "BLOCKED";
  score: number | null;
  attempts: number;
  maxAttempts: number;
  candidate?: Gap1CandidateRecord;
  x: number;
  y: number;
}

interface DagEdge {
  fromId: string;
  toId: string;
  kind: "rank_order" | "pivot_verified" | "pivot_decided";
  label?: string;
}

const PAGE_SIZE = 24;
const NODE_W = 210;
const NODE_H = 74;
const COL_GAP = 54;
const ROW_GAP = 42;
const PAD_X = 28;
const PAD_Y = 28;

function stateColors(state: DagNode["state"]): {
  fill: string;
  stroke: string;
  dot: string;
  badgeText: string;
} {
  switch (state) {
    case "VALIDATED":
      return {
        fill: "#0f241c",
        stroke: "#10b981",
        dot: "#34d399",
        badgeText: "text-emerald-600 dark:text-emerald-400",
      };
    case "ATTEMPTING":
      return {
        fill: "#101e36",
        stroke: "#3b82f6",
        dot: "#60a5fa",
        badgeText: "text-blue-600 dark:text-blue-400",
      };
    case "ABANDONED":
      return {
        fill: "#2a1215",
        stroke: "#ef4444",
        dot: "#f87171",
        badgeText: "text-red-600 dark:text-red-400",
      };
    case "BLOCKED":
      return {
        fill: "#291e0d",
        stroke: "#f59e0b",
        dot: "#fbbf24",
        badgeText: "text-amber-600 dark:text-amber-400",
      };
    default:
      return {
        fill: "#131926",
        stroke: "#475569",
        dot: "#94a3b8",
        badgeText: "text-slate-500 dark:text-slate-400",
      };
  }
}

export function Gap2DecisionDag({
  candidates,
  trace,
  pivotThreshold,
  algorithmLabel,
  selectedCandidateId,
  onSelectCandidateId,
}: Gap2DecisionDagProps) {
  const [filterMode, setFilterMode] = useState<DagFilterMode>("all");
  const [showRankOrder, setShowRankOrder] = useState(false);
  const [page, setPage] = useState(0);
  const [zoom, setZoom] = useState(1);
  const [expanded, setExpanded] = useState(false);

  const pivotNodeIds = useMemo(() => {
    const ids = new Set<string>();
    for (const ev of trace) {
      if (
        ev.eventType === "PIVOT_VERIFIED" ||
        ev.eventType === "GAP2_PIVOT" ||
        ev.eventType === "ABANDON" ||
        ev.eventType === "FAILURE" ||
        ev.eventType === "SCOPE_BLOCKED"
      ) {
        if (ev.candidateId) ids.add(ev.candidateId);
        if (ev.toCandidateId) ids.add(ev.toCandidateId);
      }
    }
    return ids;
  }, [trace]);

  const {
    allFilteredItems,
    nodes,
    edges,
    causalEdgeCount,
    svgWidth,
    svgHeight,
    usingStageFallback,
    totalPages,
    safePage,
  } = useMemo(() => {
    let rawItems: Array<{
      id: string;
      rank: number;
      label: string;
      location: string;
      state: DagNode["state"];
      score: number | null;
      attempts: number;
      maxAttempts: number;
      candidate?: Gap1CandidateRecord;
    }> = [];
    let fallbackMode = false;

    if (candidates.length > 0) {
      rawItems = candidates.map((c, idx) => ({
        id: c.findingId || `cand-${idx + 1}`,
        rank: c.rank ?? idx + 1,
        label: c.title,
        location: c.location,
        state: c.state || "PENDING",
        score: c.compositeScore ?? null,
        attempts: c.attempts ?? 0,
        maxAttempts: c.maxAttempts ?? pivotThreshold,
        candidate: c,
      }));
    } else if (trace.length > 0) {
      fallbackMode = true;
      const seen = new Map<string, (typeof rawItems)[number]>();
      for (const ev of trace) {
        const cid = ev.candidateId || `stage-${seen.size + 1}`;
        const existing = seen.get(cid);
        const nextState: DagNode["state"] =
          ev.eventType === "COMPLETED" || ev.eventType === "PIVOT_VERIFIED"
            ? "VALIDATED"
            : ev.eventType === "SCOPE_BLOCKED"
              ? "BLOCKED"
              : ev.eventType === "ABANDON" || ev.eventType === "FAILURE"
                ? "ABANDONED"
                : "ATTEMPTING";
        if (!existing) {
          seen.set(cid, {
            id: cid,
            rank: seen.size + 1,
            label: ev.candidateId ? `${ev.candidateId}` : ev.eventType,
            location: ev.detail.slice(0, 48),
            state: nextState,
            score: null,
            attempts: ev.attempt ?? 1,
            maxAttempts: ev.maxAttempts ?? pivotThreshold,
          });
        } else {
          existing.state = nextState;
          if (typeof ev.attempt === "number") existing.attempts = Math.max(existing.attempts, ev.attempt);
        }
      }
      rawItems = Array.from(seen.values());
    }

    const filtered = rawItems.filter((item) => {
      if (filterMode === "found") return item.state === "VALIDATED";
      if (filterMode === "pivots") {
        return pivotNodeIds.has(item.id) || item.state === "ABANDONED" || item.state === "BLOCKED";
      }
      return true;
    });

    const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    const currentPage = Math.min(page, pages - 1);
    const pageSlice = filtered.slice(currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE);

    const cols = Math.min(4, Math.max(1, pageSlice.length));
    const laidOutNodes: DagNode[] = pageSlice.map((item, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      return {
        ...item,
        x: PAD_X + col * (NODE_W + COL_GAP),
        y: PAD_Y + row * (NODE_H + ROW_GAP),
      };
    });

    const nodeMap = new Map(laidOutNodes.map((n) => [n.id, n]));
    const builtEdges: DagEdge[] = [];

    // Authoritative causal pivot redirection edges from recorded GAP-2 trace only
    const seenPivotPairs = new Set<string>();
    let causalCount = 0;
    for (const ev of trace) {
      if (ev.candidateId && ev.toCandidateId && ev.candidateId !== ev.toCandidateId) {
        if (nodeMap.has(ev.candidateId) && nodeMap.has(ev.toCandidateId)) {
          const pairKey = `${ev.candidateId}->${ev.toCandidateId}`;
          if (!seenPivotPairs.has(pairKey)) {
            seenPivotPairs.add(pairKey);
            causalCount += 1;
            builtEdges.push({
              fromId: ev.candidateId,
              toId: ev.toCandidateId,
              kind: ev.pivotExecuted || ev.eventType === "PIVOT_VERIFIED" ? "pivot_verified" : "pivot_decided",
              label: ev.pivotExecuted || ev.eventType === "PIVOT_VERIFIED" ? "PIVOT VERIFIED" : "REDIRECT",
            });
          }
        }
      }
    }

    // Optional display-only rank-order guide edges (explicitly opt-in, never presented as causal)
    if (showRankOrder) {
      for (let i = 0; i < laidOutNodes.length - 1; i += 1) {
        const a = laidOutNodes[i];
        const b = laidOutNodes[i + 1];
        const pairKey = `${a.id}->${b.id}`;
        if (!seenPivotPairs.has(pairKey)) {
          builtEdges.push({ fromId: a.id, toId: b.id, kind: "rank_order" });
        }
      }
    }

    const rows = Math.max(1, Math.ceil(laidOutNodes.length / Math.max(1, cols)));
    const w = Math.max(680, PAD_X * 2 + cols * NODE_W + Math.max(0, cols - 1) * COL_GAP);
    const h = Math.max(150, PAD_Y * 2 + rows * NODE_H + Math.max(0, rows - 1) * ROW_GAP + 14);

    return {
      allFilteredItems: filtered,
      nodes: laidOutNodes,
      edges: builtEdges,
      causalEdgeCount: causalCount,
      svgWidth: w,
      svgHeight: h,
      usingStageFallback: fallbackMode,
      totalPages: pages,
      safePage: currentPage,
    };
  }, [candidates, trace, pivotThreshold, filterMode, pivotNodeIds, page, showRankOrder]);

  useEffect(() => {
    setPage(0);
  }, [filterMode, candidates.length]);

  const selectedNode = useMemo(() => {
    const onPage = nodes.find((n) => n.id === selectedCandidateId);
    if (onPage) return onPage;
    const match = allFilteredItems.find((n) => n.id === selectedCandidateId);
    return match ? { ...match, x: 0, y: 0 } : null;
  }, [nodes, allFilteredItems, selectedCandidateId]);

  const selectedTraceEvents = useMemo(() => {
    if (!selectedNode) return [];
    return trace.filter(
      (ev) => ev.candidateId === selectedNode.id || ev.toCandidateId === selectedNode.id
    );
  }, [trace, selectedNode]);

  const pageStart = allFilteredItems.length === 0 ? 0 : safePage * PAGE_SIZE + 1;
  const pageEnd = Math.min(allFilteredItems.length, (safePage + 1) * PAGE_SIZE);

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <GitBranch className="h-4 w-4 text-blue-500" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              GAP-2 Decision-Pivoting Graph (Interactive DAG)
            </h3>
            {algorithmLabel && (
              <span
                className={`text-[11px] font-mono ${
                  algorithmLabel === "GAP-1-validated"
                    ? "text-emerald-600 dark:text-emerald-400"
                    : "text-blue-600 dark:text-blue-400"
                }`}
              >
                &middot; {algorithmLabel}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {usingStageFallback
              ? "Visualizing authoritative GAP-2 execution stage transitions (0 vulnerability candidates prioritized)."
              : "Click any candidate node to inspect GAP-1 reasoning, usability rank, and GAP-2 probe/pivot provenance. Only recorded causal pivots render as directed edges by default."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Filter Controls matching v1.7.1 */}
          <div
            role="group"
            aria-label="Filter GAP-2 graph nodes"
            className="inline-flex rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] p-0.5 text-[11px] font-medium"
          >
            {(
              [
                ["all", "All Surface"],
                ["found", "Found Only"],
                ["pivots", "Pivots"],
              ] as const
            ).map(([mode, label]) => (
              <button
                key={mode}
                type="button"
                aria-pressed={filterMode === mode}
                onClick={() => setFilterMode(mode)}
                className={`rounded px-2.5 py-1 transition-colors whitespace-nowrap ${
                  filterMode === mode
                    ? "bg-blue-600 text-white"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <button
            type="button"
            aria-pressed={showRankOrder}
            onClick={() => setShowRankOrder((v) => !v)}
            className={`rounded-md border px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
              showRankOrder
                ? "border-blue-500 bg-blue-600/15 text-blue-600 dark:text-blue-400"
                : "border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
            }`}
          >
            {showRankOrder ? "Hide Rank Order" : "Show Rank Order"}
          </button>

          {/* Zoom & Viewport Controls */}
          <div className="inline-flex items-center gap-1">
            <button
              type="button"
              aria-label="Zoom out GAP-2 graph"
              onClick={() => setZoom((z) => Math.max(0.65, Number((z - 0.15).toFixed(2))))}
              className="rounded border border-slate-200 dark:border-slate-700 p-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <ZoomOut className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <span className="text-[11px] font-mono tabular-nums text-slate-500 w-10 text-center">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              aria-label="Zoom in GAP-2 graph"
              onClick={() => setZoom((z) => Math.min(1.5, Number((z + 0.15).toFixed(2))))}
              className="rounded border border-slate-200 dark:border-slate-700 p-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <ZoomIn className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              aria-label="Reset GAP-2 graph zoom"
              onClick={() => setZoom(1)}
              className="rounded border border-slate-200 dark:border-slate-700 p-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              aria-label={expanded ? "Collapse GAP-2 graph height" : "Expand GAP-2 graph height"}
              onClick={() => setExpanded((e) => !e)}
              className="rounded border border-slate-200 dark:border-slate-700 p-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              {expanded ? (
                <Minimize2 className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <Maximize2 className="h-3.5 w-3.5" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Legend + Pagination Summary */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] font-mono text-slate-500 dark:text-slate-400">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-emerald-400" aria-hidden="true" />
          VALIDATED
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-blue-400" aria-hidden="true" />
          ATTEMPTING
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-red-400" aria-hidden="true" />
          ABANDONED
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-amber-400" aria-hidden="true" />
          BLOCKED
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-slate-400" aria-hidden="true" />
          PENDING
        </span>
        <span className="inline-flex items-center gap-1.5 text-amber-600 dark:text-amber-400">
          — Causal Pivots ({causalEdgeCount})
        </span>
        {showRankOrder && (
          <span className="inline-flex items-center gap-1.5 text-slate-400">
            ··· Rank Order (Display Only)
          </span>
        )}
        <span className="ml-auto">
          Threshold k={pivotThreshold} &middot;{" "}
          {allFilteredItems.length > 0
            ? `Showing ${pageStart}–${pageEnd} of ${allFilteredItems.length} node(s)`
            : "0 nodes"}
        </span>
      </div>

      {totalPages > 1 && (
        <div
          data-testid="gap2-dag-pagination"
          className="flex items-center justify-between rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] px-3 py-1.5 text-xs font-mono"
        >
          <span className="text-slate-600 dark:text-slate-400">
            Page {safePage + 1} of {totalPages} (all {allFilteredItems.length} candidates preserved — zero truncation)
          </span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={safePage === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-slate-700 px-2 py-0.5 text-[11px] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40"
            >
              <ChevronLeft className="h-3 w-3" aria-hidden="true" />
              Prev
            </button>
            <button
              type="button"
              disabled={safePage >= totalPages - 1}
              onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
              className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-slate-700 px-2 py-0.5 text-[11px] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40"
            >
              Next
              <ChevronRight className="h-3 w-3" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      {/* Interactive SVG DAG Canvas */}
      {nodes.length === 0 ? (
        <div className="rounded-md border border-dashed border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] py-8 text-center text-xs text-slate-500 dark:text-slate-400">
          {filterMode === "all"
            ? "No GAP-1 candidates or GAP-2 transitions recorded for this run yet."
            : `No nodes match the "${filterMode === "found" ? "Found Only" : "Pivots"}" filter.`}
        </div>
      ) : (
        <div
          data-testid="gap2-dag-canvas"
          className={`overflow-auto rounded-md border border-slate-200 dark:border-slate-800 bg-[#090D16] custom-scroll transition-all ${
            expanded ? "max-h-[480px]" : "max-h-[290px]"
          }`}
        >
          <svg
            width={Math.round(svgWidth * zoom)}
            height={Math.round(svgHeight * zoom)}
            viewBox={`0 0 ${svgWidth} ${svgHeight}`}
            role="img"
            aria-label="GAP-2 Decision-Pivoting Directed Acyclic Graph"
            className="block select-none"
          >
            <defs>
              <marker
                id="arrow-seq"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="5"
                markerHeight="5"
                orient="auto-start-reverse"
              >
                <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#475569" />
              </marker>
              <marker
                id="arrow-pivot"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 9 5 L 0 9 z" fill="#f59e0b" />
              </marker>
              <marker
                id="arrow-redirect"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 9 5 L 0 9 z" fill="#38bdf8" />
              </marker>
            </defs>

            {/* Edges */}
            {edges.map((edge, idx) => {
              const from = nodes.find((n) => n.id === edge.fromId);
              const to = nodes.find((n) => n.id === edge.toId);
              if (!from || !to) return null;

              const sameRow = from.y === to.y;
              let pathD: string;
              if (sameRow && to.x > from.x) {
                const x1 = from.x + NODE_W;
                const y1 = from.y + NODE_H / 2;
                const x2 = to.x - 4;
                const y2 = to.y + NODE_H / 2;
                const cx = (x1 + x2) / 2;
                pathD = `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`;
              } else {
                const x1 = from.x + NODE_W / 2;
                const y1 = from.y + NODE_H;
                const x2 = to.x + NODE_W / 2;
                const y2 = to.y - 4;
                const cy = (y1 + y2) / 2;
                pathD = `M ${x1} ${y1} C ${x1} ${cy}, ${x2} ${cy}, ${x2} ${y2}`;
              }

              const isVerifiedPivot = edge.kind === "pivot_verified";
              const isRedirect = edge.kind === "pivot_decided";
              const isCausal = isVerifiedPivot || isRedirect;
              const strokeColor = isVerifiedPivot ? "#f59e0b" : isRedirect ? "#38bdf8" : "#334155";
              return (
                <g key={`${edge.fromId}-${edge.toId}-${idx}`}>
                  <path
                    d={pathD}
                    fill="none"
                    stroke={strokeColor}
                    strokeWidth={isCausal ? 2.2 : 1.1}
                    strokeDasharray={isCausal ? undefined : "3 4"}
                    strokeOpacity={isCausal ? 1 : 0.65}
                    markerEnd={
                      isVerifiedPivot
                        ? "url(#arrow-pivot)"
                        : isRedirect
                          ? "url(#arrow-redirect)"
                          : "url(#arrow-seq)"
                    }
                  />
                  {isCausal && edge.label && (
                    <text
                      x={(from.x + to.x + NODE_W) / 2}
                      y={(from.y + to.y + NODE_H) / 2 - 4}
                      textAnchor="middle"
                      fill={isVerifiedPivot ? "#fbbf24" : "#7dd3fc"}
                      fontSize="9"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {edge.label}
                    </text>
                  )}
                </g>
              );
            })}

            {/* Nodes */}
            {nodes.map((node) => {
              const palette = stateColors(node.state);
              const isSelected = node.id === selectedCandidateId;
              const shortTitle = node.label.length > 26 ? `${node.label.slice(0, 25)}…` : node.label;
              const shortLoc = node.location.length > 28 ? `${node.location.slice(0, 27)}…` : node.location;
              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x}, ${node.y})`}
                  role="button"
                  tabIndex={0}
                  aria-label={`Inspect node #${node.rank}: ${node.label} (${node.state})`}
                  onClick={() => onSelectCandidateId(isSelected ? null : node.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onSelectCandidateId(isSelected ? null : node.id);
                    }
                  }}
                  className="cursor-pointer focus:outline-none"
                >
                  <rect
                    width={NODE_W}
                    height={NODE_H}
                    rx={8}
                    fill={palette.fill}
                    stroke={isSelected ? "#60a5fa" : palette.stroke}
                    strokeWidth={isSelected ? 2.5 : 1.4}
                  />
                  <circle cx={14} cy={17} r={4} fill={palette.dot} />
                  <text
                    x={24}
                    y={20}
                    fill="#94a3b8"
                    fontSize="10"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    #{node.rank} · {node.state}
                  </text>
                  <text
                    x={NODE_W - 10}
                    y={20}
                    textAnchor="end"
                    fill="#cbd5e1"
                    fontSize="10"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {node.score !== null ? node.score.toFixed(2) : "—"}
                  </text>
                  <text
                    x={12}
                    y={40}
                    fill="#f8fafc"
                    fontSize="11.5"
                    fontWeight="600"
                    fontFamily="DM Sans, system-ui, sans-serif"
                  >
                    {shortTitle}
                  </text>
                  <text
                    x={12}
                    y={58}
                    fill="#64748b"
                    fontSize="9.5"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {shortLoc}
                  </text>
                  <text
                    x={NODE_W - 10}
                    y={58}
                    textAnchor="end"
                    fill="#94a3b8"
                    fontSize="9.5"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {node.attempts}/{node.maxAttempts}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      )}

      {/* Accessible Quick Node Selector Buttons (supports keyboard & screen readers) */}
      {nodes.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] font-mono text-slate-500 mr-1">Inspect node:</span>
          {nodes.slice(0, 8).map((n) => (
            <button
              key={`btn-${n.id}`}
              type="button"
              onClick={() => onSelectCandidateId(selectedCandidateId === n.id ? null : n.id)}
              className={`rounded border px-2 py-0.5 text-[11px] font-mono transition-colors ${
                selectedCandidateId === n.id
                  ? "border-blue-500 bg-blue-600 text-white"
                  : "border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] text-slate-700 dark:text-slate-300 hover:border-blue-400"
              }`}
            >
              #{n.rank} {n.label.slice(0, 18)}
            </button>
          ))}
        </div>
      )}

      {/* Clickable Node Detail Inspector Drawer (v1.7.1 parity) */}
      {selectedNode && (
        <div
          data-testid="gap2-node-inspector"
          className="rounded-md border border-blue-500/40 bg-slate-50 dark:bg-[#0B0E14] p-4 space-y-3"
        >
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                <span className="font-semibold text-blue-600 dark:text-blue-400">
                  Node #{selectedNode.rank} ({selectedNode.id})
                </span>
                <span className={stateColors(selectedNode.state).badgeText}>{selectedNode.state}</span>
                {selectedNode.candidate?.algorithm && (
                  <span className="text-slate-500">&middot; {selectedNode.candidate.algorithm}</span>
                )}
              </div>
              <h4 className="mt-0.5 text-sm font-semibold text-slate-900 dark:text-white">
                {selectedNode.label}
              </h4>
            </div>
            <button
              type="button"
              aria-label="Close node detail inspector"
              onClick={() => onSelectCandidateId(null)}
              className="rounded p-1 text-slate-500 hover:bg-slate-200 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-white"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs font-mono">
            <div>
              <div className="text-[10px] uppercase text-slate-500">Composite Score</div>
              <div className="text-slate-900 dark:text-slate-100">
                {selectedNode.score !== null ? selectedNode.score.toFixed(3) : "Unmeasured"}
              </div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-slate-500">Usability / Viable</div>
              <div className="text-slate-900 dark:text-slate-100">
                {selectedNode.candidate?.usabilityRank || "Unmeasured"}
                {selectedNode.candidate?.exploitViable === true
                  ? " · Viable"
                  : selectedNode.candidate?.exploitViable === false
                    ? " · Non-Viable"
                    : ""}
              </div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-slate-500">Attempts / Threshold</div>
              <div className="text-slate-900 dark:text-slate-100">
                {selectedNode.attempts} / {selectedNode.maxAttempts}
              </div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-slate-500">CVSS / Confidence</div>
              <div className="text-slate-900 dark:text-slate-100">
                {selectedNode.candidate?.cvssScore !== null && selectedNode.candidate?.cvssScore !== undefined
                  ? selectedNode.candidate.cvssScore
                  : "Unmeasured"}{" "}
                /{" "}
                {selectedNode.candidate?.confidence !== null && selectedNode.candidate?.confidence !== undefined
                  ? `${selectedNode.candidate.confidence}%`
                  : "Unmeasured"}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-xs">
            <div>
              <span className="font-mono text-[11px] text-slate-500">Location: </span>
              <span className="font-mono text-slate-800 dark:text-slate-200 break-all">{selectedNode.location}</span>
            </div>
            {(selectedNode.candidate?.cweId || selectedNode.candidate?.owaspCategory) && (
              <div>
                <span className="font-mono text-[11px] text-slate-500">Taxonomy: </span>
                <span className="font-mono text-slate-800 dark:text-slate-200">
                  {[selectedNode.candidate?.cweId, selectedNode.candidate?.owaspCategory].filter(Boolean).join(" · ")}
                </span>
              </div>
            )}
            {(selectedNode.candidate?.toolSelected || selectedNode.candidate?.toolInvocationId) && (
              <div>
                <span className="font-mono text-[11px] text-slate-500">Probe / Tool: </span>
                <span className="font-mono text-slate-800 dark:text-slate-200">
                  {selectedNode.candidate?.toolSelected || "—"}
                  {selectedNode.candidate?.toolInvocationId ? ` (${selectedNode.candidate.toolInvocationId})` : ""}
                  {selectedNode.candidate?.httpStatus ? ` · HTTP ${selectedNode.candidate.httpStatus}` : ""}
                </span>
              </div>
            )}
            {(selectedNode.candidate?.verificationState || selectedNode.candidate?.agentAssignment) && (
              <div>
                <span className="font-mono text-[11px] text-slate-500">Verification / Agent: </span>
                <span className="font-mono text-slate-800 dark:text-slate-200">
                  {selectedNode.candidate?.verificationState || "—"}
                  {selectedNode.candidate?.agentAssignment ? ` · ${selectedNode.candidate.agentAssignment}` : ""}
                </span>
              </div>
            )}
          </div>

          {selectedNode.candidate?.reasoning && (
            <div className="rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] px-3 py-2 text-xs text-slate-700 dark:text-slate-300">
              <span className="font-mono text-[10px] uppercase text-slate-500 block mb-0.5">
                Decision / Triage Reasoning
              </span>
              {selectedNode.candidate.reasoning}
            </div>
          )}

          {selectedNode.candidate?.stateTransitionReason && (
            <div className="text-[11px] font-mono text-amber-600 dark:text-amber-400">
              Transition Reason: {selectedNode.candidate.stateTransitionReason}
            </div>
          )}

          {selectedTraceEvents.length > 0 && (
            <div className="space-y-1">
              <div className="text-[10px] font-mono uppercase text-slate-500">
                Linked GAP-2 Trace Events ({selectedTraceEvents.length})
              </div>
              {selectedTraceEvents.slice(-5).map((ev, i) => (
                <div key={i} className="text-[11px] font-mono text-slate-600 dark:text-slate-400">
                  [{ev.eventType}] {ev.detail}
                  {ev.toolInvocationId ? ` · inv=${ev.toolInvocationId}` : ""}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
