(() => {
  if (window.__ANH_GLOBAL_LOADED__ || document.querySelector('script[data-anh-global="1"]')) {
    return;
  }
  const script = document.createElement("script");
  script.type = "module";
  script.dataset.anhGlobal = "1";
  script.src = "https://anh-dashboard-881238.web.app/global.js";
  (document.head || document.body || document.documentElement).appendChild(script);
})();
