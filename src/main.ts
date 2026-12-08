import "./styles/main.css";
import { initLanguage } from "./ui/i18n";
import { initPlayground } from "./ui/playground";
import { initVisualizer } from "./ui/visualizer";

initLanguage();

const view = document.body.dataset.view;
if (view === "playground") initPlayground();
if (view === "math") initVisualizer();

const theme = localStorage.getItem("chacha20-theme") ?? "dark";
document.documentElement.dataset.theme = theme;
document.getElementById("theme-toggle")?.addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("chacha20-theme", next);
});
