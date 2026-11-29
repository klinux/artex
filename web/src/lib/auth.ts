// The console session lives in an HttpOnly cookie (artex_token) that the Go
// server sets on login and setup. No script can read it, so nothing here
// stores, reads or forwards a token: requests carry the cookie on their own
// (fetch with credentials), and the signed-in state comes from the server.

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export interface SessionState {
  authenticated: boolean;
  subject?: string;
  expires_at?: number;
}

// Mock demo: no backend and no real login; the route guard lets everything through.
const isMock = () => typeof process !== "undefined" && process.env.NEXT_PUBLIC_MOCK === "1";

export const auth = {
  // session asks the server whether this browser holds a valid session cookie.
  // A network failure reads as signed out.
  async session(): Promise<SessionState> {
    if (isMock()) return { authenticated: true, subject: "ARTEX" };
    try {
      const r = await fetch("/api/auth/session", { credentials: "same-origin", cache: "no-store" });
      if (!r.ok) return { authenticated: false };
      const body = (await r.json()) as SessionState;
      return { ...body, authenticated: body.authenticated === true };
    } catch {
      return { authenticated: false };
    }
  },

  // logout asks the server to expire the HttpOnly cookie, which script cannot clear.
  async logout(): Promise<void> {
    if (isMock()) return;
    try {
      await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
    } catch {
      // Signed out locally either way; the next request without a cookie is refused.
    }
  },

  // currentUser is the display identity of the session; no signature check is needed for display.
  async currentUser(): Promise<CurrentUser | null> {
    const s = await this.session();
    if (!s.authenticated) return null;
    const username = s.subject || "ARTEX";
    return { id: "1", name: username, username, email: "", avatar: "", role: "operator" };
  },
};
