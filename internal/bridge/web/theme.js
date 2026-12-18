try {
  const theme = localStorage.getItem("lite-mail-theme");
  if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;
} catch {
  // Use the system preference when browser storage is disabled.
}
