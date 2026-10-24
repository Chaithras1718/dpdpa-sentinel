// Frontend runtime configuration. Edit this file to point the dashboard at a different backend.
//
//  - Opened through the frontend dev server (port 5173): talk to the backend on port 8000.
//  - Opened through the backend itself (http://127.0.0.1:8000): same origin, nothing to configure.
//  - Served by the combined web deployment under /engine/ (company portal at /): same origin, prefixed with /engine.
//  - Deployed behind one domain: leave it empty. Deployed separately: set the backend's full URL.
window.SENTINEL_API_BASE = window.SENTINEL_API_BASE ??
  (location.port === "5173" ? `${location.protocol}//${location.hostname}:8000`
    : location.pathname === "/engine" || location.pathname.startsWith("/engine/") ? "/engine" : "");
