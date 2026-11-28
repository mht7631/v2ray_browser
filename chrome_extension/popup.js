
// language: JavaScript, file: popup.js, target: Chrome Extension

// V2Ray Browser Switcher — Popup Controller

const bridgeDot = document.getElementById("bridgeDot");
const statusSubtitle = document.getElementById("statusSubtitle");
const togglePowerBtn = document.getElementById("togglePowerBtn");
const powerText = document.getElementById("powerText");
const alertBox = document.getElementById("alertBox");
const securityNotice = document.getElementById("securityNotice");
const uriInput = document.getElementById("uriInput");
const addUriBtn = document.getElementById("addUriBtn");
const pasteClipboardBtn = document.getElementById("pasteClipboardBtn");
const pingAllBtn = document.getElementById("pingAllBtn");
const clearAllBtn = document.getElementById("clearAllBtn");
const profilesList = document.getElementById("profilesList");
const profileCount = document.getElementById("profileCount");
const bypassIrCheck = document.getElementById("bypassIrCheck");
const xrayPathInput = document.getElementById("xrayPathInput");
const savePathBtn = document.getElementById("savePathBtn");
const toggleAddBarBtn = document.getElementById("toggleAddBarBtn");
const addSection = document.getElementById("addSection");
const toggleSettingsBtn = document.getElementById("toggleSettingsBtn");
const settingsBox = document.getElementById("settingsBox");

let state = {
  profiles: [],
  activeProfileId: null,
  isConnected: false,
  securityWarning: "",
  settings: {
    bypassIr: true,
    xrayPath: ""
  }
};

let pingTestRunning = false;

function showAlert(msg) {
  if (!alertBox) return;

  if (!msg) {
    alertBox.classList.add("hidden");
    alertBox.textContent = "";
    return;
  }

  alertBox.textContent = msg;
  alertBox.classList.remove("hidden");
}

function safeBase64Decode(str) {
  const cleaned = str.trim().replace(/-/g, "+").replace(/_/g, "/");
  const pad = cleaned.length % 4;
  const padded = pad ? cleaned + "=".repeat(4 - pad) : cleaned;

  return decodeURIComponent(escape(atob(padded)));
}

function parseUriClientSide(uri) {
  const trimmed = uri.trim();
  if (!trimmed) return null;

  try {
    if (trimmed.startsWith("vmess://")) {
      const jsonStr = safeBase64Decode(trimmed.slice(8));
      const data = JSON.parse(jsonStr);
      const host = data.add || "unknown";
      const port = Number(data.port || 443);
      const remark = data.ps || `VMess (${host}:${port})`;

      return {
        protocol: "VMESS",
        remark,
        address: host,
        port,
        uri: trimmed
      };
    }

    if (trimmed.startsWith("ss://")) {
      let body = trimmed.slice(5);
      let remark = "";

      const hashIndex = body.indexOf("#");

      if (hashIndex >= 0) {
        remark = decodeURIComponent(body.slice(hashIndex + 1));
        body = body.slice(0, hashIndex);
      }

      const queryIndex = body.indexOf("?");

      if (queryIndex >= 0) {
        body = body.slice(0, queryIndex);
      }

      let userInfo;
      let hostPort;

      const atIndex = body.lastIndexOf("@");

      if (atIndex >= 0) {
        userInfo = body.slice(0, atIndex);
        hostPort = body.slice(atIndex + 1);

        if (!userInfo.includes(":")) {
          userInfo = safeBase64Decode(userInfo);
        }
      } else {
        const decoded = safeBase64Decode(body);
        const decodedAt = decoded.lastIndexOf("@");

        if (decodedAt < 0) return null;

        userInfo = decoded.slice(0, decodedAt);
        hostPort = decoded.slice(decodedAt + 1);
      }

      if (!userInfo.includes(":")) return null;

      const endpoint = new URL(`http://${hostPort}`);
      const host = endpoint.hostname;
      const port = Number(endpoint.port || 8388);

      if (!host || !port || port > 65535) return null;

      return {
        protocol: "SS",
        remark: remark || `SS (${host}:${port})`,
        address: host,
        port,
        uri: trimmed
      };
    }

    if (
      trimmed.startsWith("vless://") ||
      trimmed.startsWith("trojan://")
    ) {
      const proto = trimmed.split("://")[0].toUpperCase();
      const urlObj = new URL(trimmed);
      const host = urlObj.hostname || "server";
      const port = Number(urlObj.port || 443);

      let decodedRemark = "";

      if (urlObj.hash) {
        decodedRemark = decodeURIComponent(urlObj.hash.slice(1));
      }

      const remark =
        decodedRemark || `${proto} (${host}:${port})`;

      return {
        protocol: proto,
        remark,
        address: host,
        port,
        uri: trimmed
      };
    }
  } catch (_) {
    return null;
  }

  return null;
}

// استخراج عدد پینگ از فرمت‌هایی مانند:
// 120 ms، 120ms، 120.5 ms
// مقادیر نامعتبر در انتهای لیست قرار می‌گیرند.
function getPingLatency(profile) {
  const value = String(profile?.ping ?? "").trim();

  if (
    !value ||
    value === "خطا" ||
    value === "در حال تست"
  ) {
    return Infinity;
  }

  const match = value.match(/^(\d+(?:\.\d+)?)\s*ms$/i);

  if (!match) return Infinity;

  const latency = Number(match[1]);

  if (!Number.isFinite(latency) || latency < 0) {
    return Infinity;
  }

  return latency;
}

// مرتب‌سازی عددی فقط روی کپی آرایه انجام می‌شود.
function getSortedProfilesForDisplay() {
  return [...state.profiles].sort((a, b) => {
    const latencyA = getPingLatency(a);
    const latencyB = getPingLatency(b);

    if (latencyA === latencyB) return 0;
    if (latencyA === Infinity) return 1;
    if (latencyB === Infinity) return -1;

    return latencyA - latencyB;
  });
}

async function checkBridgeHealth() {
  try {
    const res = await chrome.runtime.sendMessage({
      action: "GET_STATUS"
    });

    if (bridgeDot) {
      bridgeDot.className = res?.ok
        ? "status-dot online"
        : "status-dot error";
    }

    if (!res?.ok) {
      showAlert(
        res?.error ||
        "Native Host در دسترس نیست. ابتدا install.ps1 را اجرا کنید."
      );
    }

    return res;
  } catch (_) {
    if (bridgeDot) {
      bridgeDot.className = "status-dot error";
    }

    showAlert(
      "Native Host نصب یا ثبت نشده است. پوشه installer را بررسی و install.ps1 را اجرا کنید."
    );

    return null;
  }
}

function renderUI() {
  if (securityNotice) {
    securityNotice.textContent = state.securityWarning || "";
    securityNotice.classList.toggle("hidden", !state.securityWarning);
  }

  if (profileCount) {
    profileCount.textContent = String(state.profiles.length);
  }

  if (bypassIrCheck) {
    bypassIrCheck.checked = state.settings.bypassIr !== false;
  }

  if (xrayPathInput) {
    xrayPathInput.value = state.settings.xrayPath || "";
  }

  if (state.isConnected) {
    togglePowerBtn.className = "power-btn on";
    powerText.textContent = "روشن";

    const active = state.profiles.find(
      (p) => p.id === state.activeProfileId
    );

    statusSubtitle.textContent = active
      ? active.remark
      : "فعال";
  } else {
    togglePowerBtn.className = "power-btn off";
    powerText.textContent = "خاموش";
    statusSubtitle.textContent = "پروکسی مرورگر غیرفعال است";
  }

  profilesList.innerHTML = "";

  if (state.profiles.length === 0) {
    const empty = document.createElement("div");

    empty.className = "empty-state";
    empty.textContent =
      "هنوز کانفیگی اضافه نکرده‌اید. لینک vless، vmess، trojan یا ss خود را در کادر بالا وارد کنید.";

    profilesList.appendChild(empty);
    return;
  }

  // هر بار رندر، ترتیب نمایشی از روی پینگ‌ها محاسبه می‌شود.
  const displayProfiles = getSortedProfilesForDisplay();

  displayProfiles.forEach((item) => {
    const card = document.createElement("div");

    card.className =
      "profile-card" +
      (item.id === state.activeProfileId ? " active" : "");

    const info = document.createElement("div");
    info.className = "profile-info";

    const top = document.createElement("div");
    top.className = "profile-top";

    const badge = document.createElement("span");
    badge.className = "proto-badge";
    badge.textContent = item.protocol;

    const name = document.createElement("span");
    name.className = "profile-name";
    name.textContent = item.remark;

    top.appendChild(badge);
    top.appendChild(name);

    const host = document.createElement("div");
    host.className = "profile-host";
    host.textContent = `${item.address}:${item.port}`;

    info.appendChild(top);
    info.appendChild(host);

    const actions = document.createElement("div");
    actions.className = "profile-actions";

    const pingSpan = document.createElement("span");

    pingSpan.className =
      "ping-badge" +
      (item.ping === "خطا" ? " timeout" : "");

    pingSpan.textContent = item.ping || "";

    if (item.pingError) {
      pingSpan.title = item.pingError;
    }

    const delBtn = document.createElement("button");

    delBtn.className = "icon-btn";
    delBtn.title = "حذف کانفیگ";
    delBtn.textContent = "✕";

    delBtn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      await removeProfile(item.id);
    });

    actions.appendChild(pingSpan);
    actions.appendChild(delBtn);

    card.appendChild(info);
    card.appendChild(actions);

    card.addEventListener("click", async () => {
      await selectAndConnectProfile(item.id);
    });

    profilesList.appendChild(card);
  });
}

async function saveState() {
  await chrome.storage.local.set({
    profiles: state.profiles,
    activeProfileId: state.activeProfileId,
    isConnected: state.isConnected,
    settings: state.settings,
    securityWarning: state.securityWarning
  });
}

function stableObjectString(value) {
  if (Array.isArray(value)) return `[${value.map(stableObjectString).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableObjectString(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function profileDuplicateKey(uri) {
  const value = String(uri || "").trim();
  if (value.toLowerCase().startsWith("vmess://")) {
    try {
      const data = JSON.parse(safeBase64Decode(value.slice(8)));
      delete data.ps;
      return `vmess:${stableObjectString(data)}`;
    } catch (_) {
      return value;
    }
  }
  // The fragment is only the display remark for these URI schemes, not connection data.
  return value.replace(/#.*$/, "").replace(/^([A-Z][A-Z0-9+.-]*):\/\//i, (_, scheme) => `${scheme.toLowerCase()}://`);
}

function invalidUriReason(uri) {
  const value = String(uri || "").trim();
  const scheme = (value.match(/^([a-z0-9+.-]+):\/\//i) || [])[1]?.toLowerCase();
  if (!scheme) return "لینک فاقد پیشوند پروتکل معتبر است.";
  if (!["vless", "vmess", "trojan", "ss"].includes(scheme)) {
    return `پروتکل ${scheme} پشتیبانی نمی‌شود؛ فقط VLESS، VMess، Trojan و Shadowsocks پذیرفته می‌شوند.`;
  }
  if (scheme === "vmess") return "ساختار VMess قابل‌خواندن نیست؛ Base64 یا JSON لینک را بررسی کنید.";
  if (scheme === "ss") return "ساختار Shadowsocks نامعتبر است؛ بخش رمزگذاری‌شده، روش رمزنگاری، رمز عبور، میزبان و پورت را بررسی کنید.";
  return `ساختار ${scheme.toUpperCase()} نامعتبر است؛ شناسه/رمز، میزبان و پورت لینک را بررسی کنید.`;
}

function deduplicateProfiles(profiles) {
  const seen = new Set();
  const unique = [];
  let removed = 0;
  for (const profile of profiles) {
    const key = profileDuplicateKey(profile?.uri);
    if (!key || seen.has(key)) { removed++; continue; }
    seen.add(key);
    unique.push(profile);
  }
  return { profiles: unique, removed };
}

async function addUrisFromText(rawText) {
  const lines = String(rawText || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (!lines.length) {
    showAlert("هیچ لینکی برای واردسازی پیدا نشد.");
    return;
  }

  const seen = new Set(state.profiles.map((profile) => profileDuplicateKey(profile.uri)));
  let added = 0;
  let duplicates = 0;
  const rejected = [];

  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    const parsed = parseUriClientSide(line);
    if (!parsed) {
      rejected.push(`${index + 1}. ${invalidUriReason(line)}`);
      continue;
    }

    const key = profileDuplicateKey(parsed.uri);
    if (seen.has(key)) {
      duplicates++;
      continue;
    }
    seen.add(key);

    const id = "cfg_" + Date.now() + "_" + Math.random().toString(36).slice(2, 9);
    state.profiles.push({ id, ...parsed, ping: "" });
    if (!state.activeProfileId) state.activeProfileId = id;
    added++;
  }

  await saveState();
  renderUI();

  const report = [
    `گزارش واردسازی: ${lines.length} خط بررسی شد.`,
    `✓ پذیرفته‌شده: ${added}`,
    `↻ تکراری و حذف‌شده: ${duplicates}`,
    `✕ نامعتبر: ${rejected.length}`
  ];
  if (rejected.length) {
    report.push("دلایل موارد نامعتبر:", ...rejected.slice(0, 12));
    if (rejected.length > 12) report.push(`و ${rejected.length - 12} مورد دیگر...`);
  }
  showAlert(report.join("\n"));
}

async function clearAllProfiles() {
  if (!state.profiles.length) {
    showAlert("لیست کانفیگ‌ها از قبل خالی است.");
    return;
  }
  const confirmed = window.confirm(`تمام ${state.profiles.length} کانفیگ حذف شوند؟ این عمل قابل بازگشت نیست.`);
  if (!confirmed) return;

  if (state.isConnected) {
    try {
      const result = await chrome.runtime.sendMessage({ action: "DISCONNECT" });
      if (!result?.ok) throw new Error(result?.error || "قطع اتصال تأیید نشد.");
    } catch (error) {
      showAlert(`قطع اتصال کامل نشد؛ کانفیگ‌ها حذف نشدند. ${error.message || error}`);
      return;
    }
  }
  const removed = state.profiles.length;
  state.profiles = [];
  state.activeProfileId = null;
  state.isConnected = false;
  state.securityWarning = "";
  await saveState();
  renderUI();
  showAlert(`تمام ${removed} کانفیگ حذف شدند.`);
}

async function removeProfile(id) {
  const wasActive = state.activeProfileId === id;

  state.profiles = state.profiles.filter(
    (profile) => profile.id !== id
  );

  if (wasActive) {
    state.activeProfileId =
      state.profiles[0]?.id || null;

    if (state.isConnected) {
      try {
        await chrome.runtime.sendMessage({
          action: "DISCONNECT"
        });
      } catch (_) {
        // خطای قطع اتصال نباید حذف پروفایل را متوقف کند.
      }

      state.isConnected = false;
      state.securityWarning = "";
    }
  }

  await saveState();
  renderUI();
}

async function selectAndConnectProfile(id) {
  const profile = state.profiles.find(
    (p) => p.id === id
  );

  if (!profile) return;

  const previousProfileId = state.activeProfileId;
  const wasConnected = state.isConnected;

  state.activeProfileId = id;
  statusSubtitle.textContent = "در حال اتصال به لوکیشن...";

  let res;

  try {
    res = await chrome.runtime.sendMessage({
      action: "CONNECT",
      profile,
      settings: state.settings
    });
  } catch (err) {
    res = {
      ok: false,
      error: err.message || String(err)
    };
  }

  if (!res || !res.ok) {
    state.isConnected = Boolean(
      res?.connected ?? wasConnected
    );

    state.activeProfileId = state.isConnected
      ? (res?.activeProfileId || previousProfileId)
      : id;

    showAlert(
      res?.error ||
      "خطا در برقراری اتصال با پل محلی Xray"
    );
  } else {
    state.isConnected = true;
    state.securityWarning = res?.data?.warning || "";
    showAlert("");
  }

  await saveState();
  renderUI();
}

// افزودن کانفیگ
addUriBtn.addEventListener("click", async () => {
  const val = uriInput.value.trim();

  if (!val) return;

  await addUrisFromText(val);
  uriInput.value = "";
});

// دریافت کانفیگ از کلیپ‌بورد
pasteClipboardBtn.addEventListener("click", async () => {
  try {
    const clipboardText = await navigator.clipboard.readText();

    await addUrisFromText(clipboardText);
  } catch (_) {
    showAlert(
      "دسترسی به کلیپ‌بورد امکان‌پذیر نشد؛ لینک را در کادر بالا Paste کنید."
    );
  }
});

// روشن و خاموش کردن پروکسی
togglePowerBtn.addEventListener("click", async () => {
  if (state.isConnected) {
    try {
      await chrome.runtime.sendMessage({
        action: "DISCONNECT"
      });

      state.isConnected = false;
      state.securityWarning = "";

      await saveState();
      renderUI();
    } catch (err) {
      showAlert(
        `خطا در قطع اتصال: ${err.message || err}`
      );
    }

    return;
  }

  const targetId =
    state.activeProfileId ||
    state.profiles[0]?.id;

  if (!targetId) {
    showAlert(
      "ابتدا حداقل یک کانفیگ به لیست اضافه کنید."
    );
    return;
  }

  await selectAndConnectProfile(targetId);
});

// تست پینگ و مرتب‌سازی
pingAllBtn.addEventListener("click", async () => {
  if (pingTestRunning) return;

  if (!state.profiles.length) {
    showAlert("ابتدا کانفیگ اضافه کنید.");
    return;
  }

  pingTestRunning = true;
  pingAllBtn.disabled = true;

  try {
    showAlert(
      "در حال تست واقعی پروفایل‌ها از طریق تونل موقت Xray و درخواست HTTPS..."
    );

    // همه پینگ‌های قبلی پاک می‌شوند تا نتایج تست جدید ملاک باشند.
    for (const profile of state.profiles) {
      profile.ping = "در حال تست";
      delete profile.pingError;
    }

    renderUI();

    // از آرایه اصلی snapshot می‌گیریم تا ترتیب و شناسه‌ها ثابت بمانند.
    const profilesToTest = [...state.profiles];

    for (const testedProfile of profilesToTest) {
      // ممکن است کاربر پروفایلی را حذف کرده باشد.
      const profile = state.profiles.find(
        (p) => p.id === testedProfile.id
      );

      if (!profile) continue;

      try {
        const result = await chrome.runtime.sendMessage({
          action: "PING",
          uri: profile.uri
        });

        const latency = Number(result?.latency_ms);

        if (
          result?.ok &&
          Number.isFinite(latency) &&
          latency >= 0
        ) {
          profile.ping = `${latency} ms`;
          delete profile.pingError;
        } else {
          profile.ping = "خطا";
          profile.pingError =
            result?.error || "تست ناموفق";
        }
      } catch (error) {
        profile.ping = "خطا";
        profile.pingError =
          error?.message || String(error);
      }

      // بعد از هر نتیجه، UI دوباره بر اساس پینگ مرتب می‌شود.
      renderUI();
    }

    await saveState();

    const successful = state.profiles.filter(
      (p) => getPingLatency(p) !== Infinity
    ).length;

    const failed = state.profiles.length - successful;

    showAlert(
      `تست تمام شد: ${successful} موفق، ${failed} ناموفق. پروفایل‌ها بر اساس کمترین پینگ مرتب شدند.`
    );

    renderUI();
  } catch (error) {
    showAlert(
      `خطا در تست پینگ: ${error.message || error}`
    );
  } finally {
    pingTestRunning = false;
    pingAllBtn.disabled = false;
  }
});

// تنظیم Bypass ایران
bypassIrCheck.addEventListener("change", async () => {
  state.settings.bypassIr = bypassIrCheck.checked;

  await saveState();

  try {
    await chrome.runtime.sendMessage({
      action: "UPDATE_BYPASS",
      bypassIr: state.settings.bypassIr
    });
  } catch (error) {
    showAlert(
      `تنظیم ذخیره شد، اما اعمال آن ناموفق بود: ${error.message || error}`
    );
  }
});

// تنظیم مسیر Xray
if (savePathBtn) {
  savePathBtn.addEventListener("click", async () => {
    showAlert(
      "مسیر Xray در کنار v2ray-native-host.exe قرار می‌گیرد و از اینجا تنظیم نمی‌شود."
    );
  });
}

// بارگذاری اطلاعات ذخیره‌شده
(async function init() {
  try {
    const stored = await chrome.storage.local.get([
      "profiles",
      "activeProfileId",
      "isConnected",
      "settings",
      "securityWarning"
    ]);

    const loadedProfiles = Array.isArray(stored.profiles) ? stored.profiles : [];
    const cleanedProfiles = deduplicateProfiles(loadedProfiles);
    state.profiles = cleanedProfiles.profiles;
    if (cleanedProfiles.removed) {
      await chrome.storage.local.set({ profiles: state.profiles });
    }

    state.activeProfileId = stored.activeProfileId || null;
    if (!state.profiles.some((profile) => profile.id === state.activeProfileId)) {
      state.activeProfileId = state.profiles[0]?.id || null;
    }

    state.isConnected = Boolean(stored.isConnected);
    state.securityWarning = stored.securityWarning || "";

    state.settings = {
      bypassIr: true,
      xrayPath: "",
      ...(stored.settings || {})
    };

    const live = await chrome.runtime.sendMessage({
      action: "GET_STATUS"
    }).catch(() => null);

    if (live?.ok) {
      state.isConnected = Boolean(live.connected);
      if (!state.isConnected) state.securityWarning = "";

      state.activeProfileId =
        live.activeProfileId ||
        state.activeProfileId;

      await chrome.storage.local.set({
        isConnected: state.isConnected,
        activeProfileId: state.activeProfileId
      });
    }

    renderUI();
    if (cleanedProfiles.removed) showAlert(`${cleanedProfiles.removed} کانفیگ تکراری از فهرست ذخیره‌شده حذف شد.`);
    await checkBridgeHealth();
  } catch (error) {
    showAlert(
      `خطا در بارگذاری اطلاعات: ${error.message || error}`
    );
  }
})();

// باز و بسته کردن بخش افزودن کانفیگ
if (toggleAddBarBtn && addSection) {
  toggleAddBarBtn.addEventListener("click", () => {
    addSection.classList.toggle("hidden");

    if (!addSection.classList.contains("hidden")) {
      uriInput.focus();
    }
  });
}

// باز و بسته کردن تنظیمات
if (toggleSettingsBtn && settingsBox) {
  toggleSettingsBtn.addEventListener("click", () => {
    settingsBox.classList.toggle("hidden");
  });
}

if (clearAllBtn) clearAllBtn.addEventListener("click", clearAllProfiles);
