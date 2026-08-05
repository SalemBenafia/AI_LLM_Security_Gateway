// react-plotly.js ships no type declarations. Its surface is small and we only
// pass data/layout/config, so a minimal declaration is more maintainable than
// pulling in the full @types/plotly.js dependency graph.
declare module "react-plotly.js" {
  import type * as React from "react";

  export interface PlotParams {
    data: any[];
    layout?: any;
    config?: any;
    frames?: any[];
    style?: React.CSSProperties;
    className?: string;
    useResizeHandler?: boolean;
    onInitialized?: (figure: any, graphDiv: HTMLElement) => void;
    onUpdate?: (figure: any, graphDiv: HTMLElement) => void;
    onError?: (err: Error) => void;
    divId?: string;
  }

  const Plot: React.ComponentType<PlotParams>;
  export default Plot;
}

declare module "plotly.js-dist-min";
