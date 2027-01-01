
import axios from "axios";

import type { HealthResponse } from "../types/common";

const baseURL = import.meta.env.VITE_API_BASE_URL || "/api";

export const CSRF_STORAGE_KEY = "cs_csrf_token";

export function setCsrfToken(token: string): void {
  sessionStorage.setItem(CSRF_STORAGE_KEY, token);
}

export function clearCsrfToken(): void {
  sessionStorage.removeItem(CSRF_STORAGE_KEY);
}

export const api = axios.create({
  baseURL,
  withCredentials: true,
  headers: {
    "Content-Type": "application/json",
  },
  timeout: 20000,
});

// Attach the session-bound CSRF token to state-changing requests.
api.interceptors.request.use((config) => {
  const method = (config.method || "get").toLowerCase();

  if (["post", "put", "patch", "delete"].includes(method)) {
    const csrf = sessionStorage.getItem(CSRF_STORAGE_KEY);

    if (csrf) {
      config.headers.set("X-CSRF-Token", csrf);
    }
  }

  return config;
});

export function extractApiError(
  err: unknown,
  fallback = "Something went wrong. Please try again."
): string {
  if (axios.isAxiosError(err)) {
    const data = err.response?.data as {
      error?: string;
      details?: Array<{ field?: string; message?: string }>;
    } | undefined;

    if (data?.details && data.details.length > 0 && data.details[0].message) {
      return data.details[0].message.replace(/^Value error,\s*/i, "");
    }

    if (data?.error) {
      return data.error;
    }

    if (err.code === "ERR_NETWORK") {
      return "Cannot reach the backend server. Confirm FastAPI is running on port 8000.";
    }
  }

  return fallback;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const response = await api.get<HealthResponse>("/health", {
    validateStatus: (status) => status === 200 || status === 503,
  });

  return response.data;
}
