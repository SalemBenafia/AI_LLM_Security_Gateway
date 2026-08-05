"use client";

import { create } from "zustand";
import type { User } from "@/lib/api";

/**
 * Zustand holds only UI-local session state. The authoritative session is the
 * HttpOnly cookie; this store exists so components can render the right shell
 * without every one of them issuing its own /auth/me request.
 */
interface AuthState {
  user: User | null;
  ready: boolean;
  setUser: (user: User | null) => void;
  setReady: (ready: boolean) => void;
  isAdmin: () => boolean;
}

export const useAuth = create<AuthState>((set, get) => ({
  user: null,
  ready: false,
  setUser: (user) => set({ user }),
  setReady: (ready) => set({ ready }),
  isAdmin: () => {
    const role = get().user?.role;
    return role === "admin" || role === "analyst";
  },
}));
