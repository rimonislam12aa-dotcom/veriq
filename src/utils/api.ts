const RAW_API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim() ?? '';
const API_BASE = RAW_API_BASE.replace(/\/+$/, '');

/**
 * Resolves backend API URLs cleanly:
 * - Same-origin relative path (`/api/...`) by default in unified deployments.
 * - Optional public `VITE_API_BASE_URL` origin when static frontend is hosted separately (e.g. GitHub Pages).
 */
export function apiUrl(path: string): string {
  const normalized = path.startsWith('/') ? path : `/${path}`;
  return `${API_BASE}${normalized}`;
}
