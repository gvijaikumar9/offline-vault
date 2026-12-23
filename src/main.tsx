import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./styles.css";

// Behave like a desktop app, not a web page: no browser context menu
// (except in text fields) and no reload / print / find shortcuts.
document.addEventListener("contextmenu", (e) => {
  const t = e.target as HTMLElement;
  if (!(t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement)) e.preventDefault();
});
document.addEventListener("keydown", (e) => {
  const k = e.key.toLowerCase();
  // (Ctrl+F is handled by the vault screen; elsewhere it would open the WebView's find bar.)
  if (e.key === "F5" || e.key === "F3" || ((e.ctrlKey || e.metaKey) && ["r", "p", "g", "f", "u", "j"].includes(k))) {
    e.preventDefault();
  }
});

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
