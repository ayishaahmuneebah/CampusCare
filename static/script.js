document.addEventListener("DOMContentLoaded", function () {
  // Mobile sidebar toggle
  var menuBtn = document.getElementById("menuBtn");
  var sidebar = document.getElementById("sidebar");
  if (menuBtn && sidebar) {
    menuBtn.addEventListener("click", function () { sidebar.classList.toggle("open"); });
    document.addEventListener("click", function (e) {
      if (window.innerWidth <= 900 && sidebar.classList.contains("open") &&
          !sidebar.contains(e.target) && !menuBtn.contains(e.target)) {
        sidebar.classList.remove("open");
      }
    });
  }

  // Flash messages: close button + auto-dismiss (except long info messages with passwords)
  document.querySelectorAll(".flash").forEach(function (f) {
    var btn = f.querySelector("button");
    if (btn) btn.addEventListener("click", function () { f.remove(); });
    if (f.classList.contains("flash-success")) setTimeout(function () { f.remove(); }, 7000);
  });

  // Confirm dialogs for dangerous actions
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      if (!window.confirm(form.getAttribute("data-confirm"))) e.preventDefault();
    });
  });

  // Image preview + client-side size/type check
  document.querySelectorAll("input[type=file][data-preview]").forEach(function (input) {
    var img = document.getElementById(input.getAttribute("data-preview"));
    input.addEventListener("change", function () {
      var file = input.files[0];
      if (!file) { if (img) img.style.display = "none"; return; }
      if (file.size > 5 * 1024 * 1024) {
        alert("Image is larger than 5 MB. Please choose a smaller file.");
        input.value = ""; if (img) img.style.display = "none"; return;
      }
      if (!/^image\/(png|jpe?g|gif|webp)$/.test(file.type)) {
        alert("Please choose a PNG, JPG, GIF or WEBP image.");
        input.value = ""; if (img) img.style.display = "none"; return;
      }
      if (img) { img.src = URL.createObjectURL(file); img.style.display = "block"; }
    });
  });

  // Character counters
  document.querySelectorAll("textarea[data-counter]").forEach(function (ta) {
    var out = document.getElementById(ta.getAttribute("data-counter"));
    var update = function () { if (out) out.textContent = ta.value.length + " / " + ta.maxLength; };
    ta.addEventListener("input", update); update();
  });

  // Password confirmation check
  document.querySelectorAll("form[data-passcheck]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      var p = form.querySelector("[name=password]"), c = form.querySelector("[name=confirm_password]");
      if (p && c && p.value !== c.value) { e.preventDefault(); alert("Passwords do not match."); c.focus(); }
    });
  });

  // Generic modal: <button data-modal="id" data-action="/url" data-f-name="value" ...>
  document.querySelectorAll("[data-modal]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var modal = document.getElementById(btn.getAttribute("data-modal"));
      if (!modal) return;
      var form = modal.querySelector("form");
      if (btn.dataset.action && form) form.setAttribute("action", btn.dataset.action);
      Object.keys(btn.dataset).forEach(function (key) {
        if (key.length > 1 && key[0] === "f" && key[1] === key[1].toUpperCase()) {
          var field = key[1].toLowerCase() + key.slice(2);
          var el = form && form.querySelector("[name='" + field + "']");
          if (!el) return;
          if (el.type === "checkbox") el.checked = btn.dataset[key] === "1";
          else el.value = btn.dataset[key];
        }
      });
      modal.classList.add("open");
    });
  });
  document.querySelectorAll(".modal").forEach(function (m) {
    m.addEventListener("click", function (e) {
      if (e.target === m || e.target.hasAttribute("data-close")) m.classList.remove("open");
    });
  });
});
