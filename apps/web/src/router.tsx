// A tiny router: real URLs (/findings, /certificates/<fingerprint>...), the browser's Back button works,
// and no extra package is needed. Vite already serves index.html for every path.
import { useEffect, useState, type AnchorHTMLAttributes, type MouseEvent } from "react";

export type Route =
  | { page: "servers" }
  | { page: "server"; id: string }
  | { page: "certificates" }
  | { page: "certificate"; fingerprint: string }
  | { page: "problems" }
  | { page: "applications" }
  | { page: "application"; id: string }
  | { page: "not-found" };

// Pure: a path in, the page it names out. Tested on its own.
export function parseRoute(pathname: string): Route {
  const parts = pathname.split("/").filter(Boolean).map(decodeURIComponent);
  const [first, second] = parts;
  if (parts.length === 0) return { page: "servers" };
  if (parts.length === 1) {
    if (first === "certificates") return { page: "certificates" };
    if (first === "problems" || first === "findings") return { page: "problems" }; // /findings was this page's first name
    if (first === "applications") return { page: "applications" };
  }
  if (parts.length === 2 && second) {
    if (first === "servers" && /^[a-z0-9.-]+:\d{1,5}$/.test(second)) return { page: "server", id: second };
    if (first === "certificates" && /^[0-9a-f]{64}$/.test(second)) return { page: "certificate", fingerprint: second };
    if (first === "applications") return { page: "application", id: second };
  }
  return { page: "not-found" };
}

export const paths = {
  servers: () => "/",
  server: (id: string) => `/servers/${encodeURIComponent(id)}`,
  certificates: () => "/certificates",
  certificate: (fingerprint: string) => `/certificates/${fingerprint}`,
  problems: () => "/problems",
  applications: () => "/applications",
  application: (id: string) => `/applications/${encodeURIComponent(id)}`,
};

export function navigate(to: string) {
  window.history.pushState(null, "", to);
  window.dispatchEvent(new PopStateEvent("popstate"));
  window.scrollTo(0, 0);
}

export function useRoute(): Route {
  const read = () => parseRoute(window.location.pathname);
  const [route, setRoute] = useState<Route>(read);
  useEffect(() => {
    const onPop = () => setRoute(read());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  return route;
}

// A normal <a href>, so it can be opened in a new tab; a plain click stays inside the app
export function Link({ href, onClick, ...rest }: AnchorHTMLAttributes<HTMLAnchorElement> & { href: string }) {
  const go = (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e);
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    navigate(href);
  };
  return <a href={href} onClick={go} {...rest} />;
}
