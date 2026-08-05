"use client";

import { Spinner } from "@/components/ui/primitives";
import { useUi } from "@/store/ui";
import dynamic from "next/dynamic";
import * as React from "react";

// Plotly is ~3 MB and touches `window` at import time, so it must be client-only
// and lazily loaded — otherwise it blocks first paint on every security page.
const Plot = dynamic(() => import("react-plotly.js"), {
  ssr: false,
  loading: () => (
    <div className="flex h-full items-center justify-center">
      <Spinner />
    </div>
  ),
});

/**
 * Categorical palette. Ordered so adjacent series stay distinguishable by
 * luminance as well as hue, which keeps them separable in greyscale and for
 * viewers with colour-vision deficiency.
 */
export const SERIES_COLORS = [
  "#3b82f6",
  "#ef4444",
  "#f59e0b",
  "#a855f7",
  "#10b981",
  "#ec4899",
  "#06b6d4",
  "#84cc16",
];

export const DECISION_COLORS: Record<string, string> = {
  ALLOW: "#16a34a",
  MODIFY: "#d97706",
  BLOCK: "#dc2626",
  HONEYPOT: "#9333ea",
};

interface ChartProps {
  data: any[];
  layout?: Record<string, any>;
  height?: number;
  title?: string;
}

export function Chart({ data, layout = {}, height = 280, title }: ChartProps) {
  const theme = useUi((s) => s.theme);
  const dark = theme === "dark";

  const base: Record<string, any> = {
    paper_bgcolor: "transparent",
    plot_bgcolor: "transparent",
    font: {
      family: "ui-sans-serif, system-ui, sans-serif",
      size: 11,
      color: dark ? "#a3adc2" : "#5b6478",
    },
    margin: { l: 48, r: 16, t: title ? 32 : 12, b: 40 },
    // Legend above the plot: a right-hand legend steals horizontal space that
    // the series themselves need on narrow viewports.
    legend: { orientation: "h", y: 1.12, x: 0, font: { size: 10 } },
    xaxis: {
      gridcolor: dark ? "#243044" : "#e8ebf0",
      zerolinecolor: dark ? "#243044" : "#e8ebf0",
      automargin: true,
    },
    yaxis: {
      gridcolor: dark ? "#243044" : "#e8ebf0",
      zerolinecolor: dark ? "#243044" : "#e8ebf0",
      automargin: true,
    },
    hoverlabel: {
      bgcolor: dark ? "#151b26" : "#ffffff",
      bordercolor: dark ? "#243044" : "#e8ebf0",
      font: { size: 11, color: dark ? "#e6eaf2" : "#1a1f2b" },
    },
    ...(title ? { title: { text: title, font: { size: 12 }, x: 0, xanchor: "left" } } : {}),
  };

  return (
    <div style={{ height }} className="w-full">
      <Plot
        data={data}
        layout={{ ...base, ...layout, autosize: true }}
        config={{ displayModeBar: false, responsive: true }}
        style={{ width: "100%", height: "100%" }}
        useResizeHandler
      />
    </div>
  );
}
