"use client";

import { create } from "zustand";

interface UiState {
  theme: "light" | "dark";
  sidebarOpen: boolean;
  liveFeedPaused: boolean;
  toggleTheme: () => void;
  setSidebar: (open: boolean) => void;
  setLiveFeedPaused: (paused: boolean) => void;
}

export const useUi = create<UiState>((set) => ({
  theme: "dark",
  sidebarOpen: true,
  liveFeedPaused: false,
  toggleTheme: () =>
    set((s) => {
      const theme = s.theme === "dark" ? "light" : "dark";
      if (typeof document !== "undefined") {
        document.documentElement.classList.toggle("dark", theme === "dark");
        localStorage.setItem("aisec-theme", theme);
      }
      return { theme };
    }),
  setSidebar: (sidebarOpen) => set({ sidebarOpen }),
  setLiveFeedPaused: (liveFeedPaused) => set({ liveFeedPaused }),
}));
