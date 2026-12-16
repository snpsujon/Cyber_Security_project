// Live password strength meter. It asks the server (POST /api/password-strength)
// so the browser and the server always apply exactly the same rules.
// The server re-checks on submit, so this is a helper, never the authority.
(function () {
  const pw = document.getElementById("password");
  if (!pw) return;
  const username = document.getElementById("username");
  const bar = document.getElementById("strength-bar");
  const label = document.getElementById("strength-label");
  const time = document.getElementById("strength-time");
  const feedback = document.getElementById("strength-feedback");
  const token = document.querySelector('meta[name="csrf-token"]').content;
  const colours = ["bg-danger", "bg-danger", "bg-warning", "bg-success", "bg-success"];
  let timer = null;

  function render(r) {
    bar.style.width = ((r.score + 1) * 20) + "%";
    bar.className = "progress-bar " + colours[r.score];
    label.textContent = r.label + (r.acceptable ? " ✓" : "");
    time.textContent = " · estimated crack time: " + r.crack_time;
    feedback.replaceChildren(...r.feedback.map(function (line) {
      const li = document.createElement("li");
      li.textContent = line;
      return li;
    }));
  }

  function check() {
    if (!pw.value) { bar.style.width = "0%"; label.textContent = "Start typing a password"; time.textContent = ""; feedback.replaceChildren(); return; }
    fetch("/api/password-strength", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRFToken": token },
      body: JSON.stringify({ password: pw.value, username: username ? username.value : "" }),
    }).then(function (res) { return res.json(); }).then(render).catch(function () {});
  }

  function schedule() { clearTimeout(timer); timer = setTimeout(check, 300); }
  pw.addEventListener("input", schedule);
  if (username) username.addEventListener("input", schedule);
})();
