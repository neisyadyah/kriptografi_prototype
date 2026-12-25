let currentUser = null;

function showAlert(id, text) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = text;
  el.style.display = "block";
}

function hideAlert(id) {
  const el = document.getElementById(id);
  if (!el) return;
  el.style.display = "none";
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function openTab(tabId) {
  hideAlert("globalAlert");
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.style.display = "none";
  });

  const target = document.getElementById(tabId);
  if (target) target.style.display = "block";

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabId);
  });

  if (tabId === "decryptTab") loadFiles();
  if (["adminDashTab", "usersTab", "logsTab"].includes(tabId)) loadAdmin();
}

function bootShell() {
  if (!currentUser) return;

  document.getElementById("loginScreen").style.display = "none";
  document.getElementById("appShell").style.display = "flex";
  document.getElementById("sidebarName").textContent = currentUser.full_name;
  document.getElementById("sidebarRole").textContent = String(currentUser.role).toUpperCase();
  document.getElementById("avatarInitial").textContent =
    (currentUser.full_name || "U").trim().charAt(0).toUpperCase();

  const isAdmin = currentUser.role === "admin";
  document.getElementById("userMenu").style.display = isAdmin ? "none" : "block";
  document.getElementById("adminMenu").style.display = isAdmin ? "block" : "none";

  openTab(isAdmin ? "adminDashTab" : "userDashTab");
}

document.getElementById("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert("loginAlert");

  const payload = {
    username: document.getElementById("loginUsername").value.trim(),
    password: document.getElementById("loginPassword").value,
    role: document.getElementById("loginRole").value,
  };

  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      return showAlert("loginAlert", data.error || "Login gagal.");
    }
    currentUser = data.user;
    bootShell();
  } catch (err) {
    showAlert("loginAlert", `Kesalahan jaringan: ${err.message}`);
  }
});

document.getElementById("logoutBtn").addEventListener("click", async () => {
  try {
    await fetch("/api/logout", { method: "POST" });
  } finally {
    window.location.reload();
  }
});

document.querySelectorAll(".nav-btn[data-tab]").forEach((btn) => {
  btn.addEventListener("click", () => openTab(btn.dataset.tab));
});

document.getElementById("encryptForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert("globalAlert");

  const fileInput = document.getElementById("encFile");
  const file = fileInput.files && fileInput.files[0];
  if (!file) {
    return showAlert("globalAlert", "Pilih dokumen terlebih dahulu.");
  }

  const fd = new FormData();
  fd.append("file", file);
  fd.append("password", document.getElementById("encPassword").value);
  fd.append("confirm_password", document.getElementById("encConfirm").value);

  try {
    const res = await fetch("/api/encrypt", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) {
      return showAlert("globalAlert", data.error || "Gagal mengenkripsi dokumen.");
    }

    document.getElementById("encOutput").textContent = JSON.stringify(data, null, 2);
    showAlert("globalAlert", `Berhasil mengenkripsi ${data.original_name}.`);
    e.target.reset();
    loadFiles();
  } catch (err) {
    showAlert("globalAlert", `Kesalahan saat enkripsi: ${err.message}`);
  }
});

async function loadFiles() {
  const tbody = document.getElementById("filesTableBody");
  if (!tbody) return;

  try {
    const res = await fetch("/api/files");
    const data = await res.json();
    if (!res.ok) {
      return showAlert("globalAlert", data.error || "Gagal memuat daftar file.");
    }

    if (!data.files || data.files.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="color:var(--muted);">Belum ada dokumen terenkripsi.</td></tr>`;
      return;
    }

    tbody.innerHTML = data.files
      .map(
        (f) => `
          <tr>
            <td>${escapeHtml(f.original_name)}</td>
            <td>${escapeHtml(f.original_size)} B / ${escapeHtml(f.encrypted_size)} B</td>
            <td class="mono">${escapeHtml(String(f.sha256_original || "").slice(0, 16))}...</td>
            <td>${escapeHtml(f.encrypt_ms)} ms</td>
            <td>
              <input type="password" id="decPw_${f.id}" placeholder="Password dekripsi" style="margin:0 0 6px;" />
              <button class="btn btn-yellow" type="button" onclick="decryptFile(${f.id})">Dekripsi &amp; Unduh</button>
            </td>
          </tr>
        `
      )
      .join("");
  } catch (err) {
    showAlert("globalAlert", `Gagal memuat file: ${err.message}`);
  }
}

async function decryptFile(fileId) {
  hideAlert("globalAlert");
  const pwInput = document.getElementById(`decPw_${fileId}`);
  const password = pwInput ? pwInput.value : "";

  try {
    const res = await fetch(`/api/decrypt/${fileId}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    });
    const data = await res.json();
    document.getElementById("decOutput").textContent = JSON.stringify(data, null, 2);

    if (!res.ok) {
      return showAlert("globalAlert", data.error || "Dekripsi gagal.");
    }

    showAlert("globalAlert", `Dekripsi berhasil (SHA-256 match: ${data.hash_match}).`);
    window.location.href = `/api/download-decrypted/${encodeURIComponent(data.download_token)}`;
  } catch (err) {
    showAlert("globalAlert", `Kesalahan saat dekripsi: ${err.message}`);
  }
}

async function loadAdmin() {
  try {
    const res = await fetch("/api/admin/overview");
    const data = await res.json();
    if (!res.ok) {
      return showAlert("globalAlert", data.error || "Gagal memuat data admin.");
    }

    document.getElementById("statUsers").textContent = data.stats.total_users;
    document.getElementById("statEncrypt").textContent = data.stats.encrypt_count;
    document.getElementById("statDecrypt").textContent = data.stats.decrypt_count;

    document.getElementById("usersTableBody").innerHTML = (data.users || [])
      .map(
        (u, i) => `
          <tr>
            <td>${i + 1}</td>
            <td>${escapeHtml(u.full_name)}</td>
            <td>${escapeHtml(u.username)}</td>
            <td>${escapeHtml(u.role)}</td>
            <td><span class="pill">${escapeHtml(u.status)}</span></td>
          </tr>
        `
      )
      .join("");

    document.getElementById("logsTableBody").innerHTML = (data.logs || [])
      .map(
        (l, i) => `
          <tr>
            <td>${i + 1}</td>
            <td>${escapeHtml(l.username)}</td>
            <td>${escapeHtml(l.role)}</td>
            <td>${escapeHtml(l.action)}</td>
            <td>${escapeHtml(l.target_file || "-")}</td>
            <td>${escapeHtml(l.created_at)}</td>
            <td><span class="pill">${escapeHtml(l.status)}</span></td>
            <td>${escapeHtml(l.detail || "-")}</td>
          </tr>
        `
      )
      .join("");
  } catch (err) {
    showAlert("globalAlert", `Gagal memuat data admin: ${err.message}`);
  }
}

(async () => {
  try {
    const res = await fetch("/api/me");
    const data = await res.json();
    if (data.user) {
      currentUser = data.user;
      bootShell();
    }
  } catch (_) {
    // Tetap di layar login jika belum ada sesi aktif
  }
})();