// Applies the saved theme and texture preference before first paint (no flash). Loaded as an
// external same-origin script so the page needs no inline script.
(function () {
  try {
    var root = document.documentElement;
    var theme = localStorage.getItem("hb-theme");
    if (theme === "light" || theme === "dark") root.setAttribute("data-theme", theme);
    if (localStorage.getItem("hb-texture") === "on") root.setAttribute("data-texture", "on");
  } catch {
    /* storage unavailable: follow the OS setting */
  }
})();
