// ============================================================================
// UPJ SMK MH — Backend Convex (Hardened, Schemaless Pure JS)
// ============================================================================
import { query, mutation } from "./_generated/server";
import { v } from "convex/values";

const SESSION_TTL_UTAMA_MS = 24 * 60 * 60 * 1000; // 24 jam
const SESSION_TTL_KASIR_MS = 12 * 60 * 60 * 1000; // 12 jam
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000; // 15 menit
const MAX_AVATAR_DATA_URL_LEN = 250000; // ~180 KB gambar terkompresi
const DEFAULT_WA_NUMBER = "6289686821086";
const DEFAULT_NOTA_SETTINGS = {
  title: "UPJ SMK MAMBA'UL HISAN",
  note: "Barang yang sudah dibeli tidak dapat ditukar kembali.",
  footer: "TERIMA KASIH ATAS KUNJUNGAN ANDA",
};

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function timingSafeEqualStr(a, b) {
  const strA = String(a ?? "");
  const strB = String(b ?? "");
  if (strA.length !== strB.length) return false;
  let diff = 0;
  for (let i = 0; i < strA.length; i++) {
    diff |= strA.charCodeAt(i) ^ strB.charCodeAt(i);
  }
  return diff === 0;
}

function generateRandomHex(byteLen = 32) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(String(text));
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

async function hashPin(pin) {
  const salt = generateRandomHex(16);
  const hash = await sha256Hex(`${salt}:${String(pin)}`);
  return `sha256$${salt}$${hash}`;
}

async function verifyPinAgainstStored(inputPin, storedPin) {
  const cleanInput = String(inputPin ?? "");
  const cleanStored = String(storedPin ?? "");
  if (!cleanInput || !cleanStored) {
    return { valid: false, needsRehash: false };
  }

  if (cleanStored.startsWith("sha256$")) {
    const parts = cleanStored.split("$");
    if (parts.length !== 3) {
      return { valid: false, needsRehash: false };
    }
    const salt = parts[1];
    const expectedHash = parts[2];
    const computedHash = await sha256Hex(`${salt}:${cleanInput}`);
    return {
      valid: timingSafeEqualStr(computedHash, expectedHash),
      needsRehash: false,
    };
  }

  // Kompatibilitas akun lama plaintext: jika cocok, otomatis di-upgrade ke hash SHA-256
  const validLegacy = timingSafeEqualStr(cleanInput, cleanStored);
  return { valid: validLegacy, needsRehash: validLegacy };
}

function normalizeWhatsApp(rawNumber) {
  if (!rawNumber) return DEFAULT_WA_NUMBER;
  let cleaned = String(rawNumber).replace(/\D/g, "");
  if (cleaned.startsWith("08")) {
    cleaned = "62" + cleaned.slice(1);
  } else if (cleaned.startsWith("8")) {
    cleaned = "62" + cleaned;
  }
  return cleaned || DEFAULT_WA_NUMBER;
}

function validateAvatarDataUrl(profileImage) {
  if (profileImage === undefined || profileImage === null || profileImage === "") {
    return undefined;
  }
  const str = String(profileImage).trim();
  if (str.length > MAX_AVATAR_DATA_URL_LEN) {
    throw new Error("Ukuran foto profil terlalu besar.");
  }
  if (!/^data:image\/(?:jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=\s]+$/i.test(str)) {
    throw new Error("Format foto profil harus gambar JPG, PNG, atau WebP.");
  }
  return str;
}

function formatTanggalSekarang() {
  return new Date().toLocaleDateString("id-ID", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function sanitizeBarangPublic(doc) {
  return {
    _id: doc._id,
    nama: doc.nama,
    kategori: doc.kategori,
    barcode: doc.barcode,
    stok: doc.stok,
    hargaJual: doc.hargaJual,
    satuan: doc.satuan,
  };
}

function sanitizeBarangFull(doc) {
  return {
    _id: doc._id,
    nama: doc.nama,
    kategori: doc.kategori,
    barcode: doc.barcode,
    stok: doc.stok,
    hargaModal: doc.hargaModal,
    hargaJual: doc.hargaJual,
    satuan: doc.satuan,
  };
}

async function readSettings(ctx) {
  const settingsDocs = await ctx.db.query("settings").collect();
  const waSetting = settingsDocs.find((s) => s.key === "wa_config");
  const notaSetting = settingsDocs.find((s) => s.key === "nota_settings");

  // Fallback baca config lama di tabel admin agar tidak hilang saat migrasi
  let waNumber = waSetting?.value;
  let notaSettings = notaSetting?.value;

  if (!waNumber || !notaSettings) {
    const adminDocs = await ctx.db.query("admin").collect();
    if (!waNumber) {
      const legacyWa = adminDocs.find((a) => a.role === "config_wa");
      if (legacyWa?.pin) waNumber = normalizeWhatsApp(legacyWa.pin);
    }
    if (!notaSettings) {
      const legacyNota = adminDocs.find((a) => a.role === "config_nota");
      if (legacyNota?.pin) {
        notaSettings = {
          title: legacyNota.pin,
          note: DEFAULT_NOTA_SETTINGS.note,
          footer: DEFAULT_NOTA_SETTINGS.footer,
        };
      }
    }
  }

  return {
    waNumber: normalizeWhatsApp(waNumber || DEFAULT_WA_NUMBER),
    notaSettings: {
      title: String(notaSettings?.title || DEFAULT_NOTA_SETTINGS.title),
      note: String(notaSettings?.note ?? DEFAULT_NOTA_SETTINGS.note),
      footer: String(notaSettings?.footer || DEFAULT_NOTA_SETTINGS.footer),
    },
  };
}

async function findSessionDoc(ctx, rawToken) {
  const cleanToken = String(rawToken ?? "").trim();
  if (!cleanToken) return null;
  const tokenHash = await sha256Hex(cleanToken);
  const now = Date.now();

  const sessions = await ctx.db.query("sessions").collect();
  const match = sessions.find(
    (s) => s.tokenHash === tokenHash && Number(s.expiresAt) > now,
  );
  if (!match) return null;

  const adminDoc = await ctx.db.get(match.adminId);
  if (!adminDoc) return null;

  return { session: match, adminDoc };
}

async function requireSession(ctx, rawToken, allowedRoles = ["utama", "kecil"]) {
  const found = await findSessionDoc(ctx, rawToken);
  if (!found) {
    throw new Error("Sesi login tidak valid atau telah berakhir. Silakan login kembali.");
  }
  if (!allowedRoles.includes(found.session.role)) {
    throw new Error("Akses ditolak: Anda tidak memiliki izin untuk tindakan ini.");
  }
  return found;
}

async function createSessionForAdmin(ctx, adminDoc, role) {
  const now = Date.now();
  const rawToken = generateRandomHex(32);
  const tokenHash = await sha256Hex(rawToken);
  const ttl = role === "utama" ? SESSION_TTL_UTAMA_MS : SESSION_TTL_KASIR_MS;
  const expiresAt = now + ttl;

  // Bersihkan sesi kedaluwarsa secara berkala
  const allSessions = await ctx.db.query("sessions").collect();
  for (const s of allSessions) {
    if (Number(s.expiresAt) <= now) {
      await ctx.db.delete(s._id);
    }
  }

  await ctx.db.insert("sessions", {
    tokenHash,
    adminId: adminDoc._id,
    role,
    nama: adminDoc.nama,
    createdAt: now,
    expiresAt,
  });

  return {
    ok: true,
    sessionToken: rawToken,
    role,
    nama: adminDoc.nama,
    adminId: adminDoc._id,
    profileImage: adminDoc.profileImage || null,
    expiresAt,
  };
}

async function revokeAllSessionsForAdmin(ctx, adminId, exceptSessionId = null) {
  const allSessions = await ctx.db.query("sessions").collect();
  for (const s of allSessions) {
    if (s.adminId === adminId && (!exceptSessionId || s._id !== exceptSessionId)) {
      await ctx.db.delete(s._id);
    }
  }
}

// ============================================================================
// QUERIES (Publik & Privat Terpisah)
// ============================================================================

export const getPublicCatalog = query({
  handler: async (ctx) => {
    const barangDocs = await ctx.db.query("barang").collect();
    const adminDocs = await ctx.db.query("admin").collect();
    const settings = await readSettings(ctx);

    const hasMainAdmin = adminDocs.some((a) => a.role === "utama");
    const kasirList = adminDocs
      .filter((a) => a.role === "Kasir")
      .map((a) => ({
        _id: a._id,
        nama: a.nama,
      }));

    return {
      barang: barangDocs.map(sanitizeBarangPublic),
      waNumber: settings.waNumber,
      notaSettings: settings.notaSettings,
      kasirList,
      hasMainAdmin,
    };
  },
});

export const verifySession = query({
  args: { sessionToken: v.string() },
  handler: async (ctx, { sessionToken }) => {
    const found = await findSessionDoc(ctx, sessionToken);
    if (!found) {
      return { valid: false };
    }
    return {
      valid: true,
      role: found.session.role,
      nama: found.adminDoc.nama,
      adminId: found.adminDoc._id,
      profileImage: found.adminDoc.profileImage || null,
      expiresAt: found.session.expiresAt,
    };
  },
});

export const getAdminDashboard = query({
  args: { sessionToken: v.string() },
  handler: async (ctx, { sessionToken }) => {
    const { session, adminDoc } = await requireSession(ctx, sessionToken, [
      "utama",
      "kecil",
    ]);

    const barangDocs = await ctx.db.query("barang").collect();
    const settings = await readSettings(ctx);
    const currentAdmin = {
      _id: adminDoc._id,
      nama: adminDoc.nama,
      role: session.role,
      profileImage: adminDoc.profileImage || null,
    };

    if (session.role === "utama") {
      const transaksiDocs = await ctx.db
        .query("transaksi")
        .order("desc")
        .take(2000);
      const adminDocs = await ctx.db.query("admin").collect();
      const keuanganDocs = await ctx.db
        .query("keuangan")
        .order("desc")
        .take(2000);
      const restockDocs = await ctx.db
        .query("restock_history")
        .order("desc")
        .take(500);

      // Jangan pernah kirim kolom pin ke browser
      const safeKasirList = adminDocs
        .filter((a) => a.role === "Kasir")
        .map((a) => ({
          _id: a._id,
          nama: a.nama,
          role: a.role,
          profileImage: a.profileImage || null,
        }));

      return {
        role: "utama",
        currentAdmin,
        barang: barangDocs.map(sanitizeBarangFull),
        transaksi: transaksiDocs,
        admin: safeKasirList,
        keuangan: keuanganDocs,
        restockHistory: restockDocs,
        waNumber: settings.waNumber,
        notaSettings: settings.notaSettings,
      };
    }

    // Mode Kasir (kecil): hargaModal, transaksi, keuangan, dan daftar admin disembunyikan di server
    const restockDocs = await ctx.db
      .query("restock_history")
      .order("desc")
      .take(100);

    return {
      role: "kecil",
      currentAdmin,
      barang: barangDocs.map(sanitizeBarangPublic),
      transaksi: [],
      admin: [],
      keuangan: [],
      restockHistory: restockDocs,
      waNumber: settings.waNumber,
      notaSettings: settings.notaSettings,
    };
  },
});

// ============================================================================
// AUTH MUTATIONS (Login, Setup Awal & Logout di Server)
// ============================================================================

export const setupMainAdmin = mutation({
  args: {
    nama: v.optional(v.string()),
    pin: v.string(),
  },
  handler: async (ctx, { nama, pin }) => {
    const adminDocs = await ctx.db.query("admin").collect();
    const existingMain = adminDocs.find((a) => a.role === "utama");
    if (existingMain) {
      return {
        ok: false,
        error: "PIN Admin Utama sudah dikonfigurasi. Silakan login.",
      };
    }

    const cleanPin = String(pin ?? "").trim();
    if (cleanPin.length < 6) {
      return {
        ok: false,
        error: "PIN Admin Utama minimal 6 karakter/angka.",
      };
    }

    const hashedPin = await hashPin(cleanPin);
    const adminId = await ctx.db.insert("admin", {
      nama: String(nama ?? "").trim() || "Admin Utama (Kepala UPJ)",
      pin: hashedPin,
      role: "utama",
      failedAttempts: 0,
      lockedUntil: null,
    });
    const adminDoc = await ctx.db.get(adminId);
    return await createSessionForAdmin(ctx, adminDoc, "utama");
  },
});

export const loginMainAdmin = mutation({
  args: { pin: v.string() },
  handler: async (ctx, { pin }) => {
    const cleanPin = String(pin ?? "").trim();
    if (!cleanPin) {
      return { ok: false, error: "PIN Admin Utama wajib diisi." };
    }

    const adminDocs = await ctx.db.query("admin").collect();
    const mainAdmin = adminDocs.find((a) => a.role === "utama");
    if (!mainAdmin) {
      return {
        ok: false,
        error: "Admin Utama belum diatur. Silakan buat PIN Admin Utama terlebih dahulu.",
      };
    }

    const now = Date.now();
    if (mainAdmin.lockedUntil && Number(mainAdmin.lockedUntil) > now) {
      const sisaMenit = Math.ceil((Number(mainAdmin.lockedUntil) - now) / 60000);
      return {
        ok: false,
        error: `Terlalu banyak percobaan salah. Coba lagi dalam ${sisaMenit} menit.`,
      };
    }

    const check = await verifyPinAgainstStored(cleanPin, mainAdmin.pin);
    if (!check.valid) {
      const attempts = Number(mainAdmin.failedAttempts ?? 0) + 1;
      const lockedUntil = attempts >= MAX_FAILED_ATTEMPTS ? now + LOCKOUT_MS : null;
      await ctx.db.patch(mainAdmin._id, {
        failedAttempts: attempts,
        lockedUntil,
      });
      return { ok: false, error: "PIN Admin Utama salah!" };
    }

    const patchData = { failedAttempts: 0, lockedUntil: null };
    if (check.needsRehash) {
      patchData.pin = await hashPin(cleanPin);
    }
    await ctx.db.patch(mainAdmin._id, patchData);

    const updated = await ctx.db.get(mainAdmin._id);
    return await createSessionForAdmin(ctx, updated, "utama");
  },
});

export const loginKasir = mutation({
  args: {
    adminId: v.id("admin"),
    pin: v.string(),
  },
  handler: async (ctx, { adminId, pin }) => {
    const cleanPin = String(pin ?? "").trim();
    if (!cleanPin) {
      return { ok: false, error: "PIN Kasir wajib diisi." };
    }

    const kasir = await ctx.db.get(adminId);
    if (!kasir || kasir.role !== "Kasir") {
      return { ok: false, error: "Akun kasir tidak ditemukan." };
    }

    const now = Date.now();
    if (kasir.lockedUntil && Number(kasir.lockedUntil) > now) {
      const sisaMenit = Math.ceil((Number(kasir.lockedUntil) - now) / 60000);
      return {
        ok: false,
        error: `Terlalu banyak percobaan salah. Coba lagi dalam ${sisaMenit} menit.`,
      };
    }

    const check = await verifyPinAgainstStored(cleanPin, kasir.pin);
    if (!check.valid) {
      const attempts = Number(kasir.failedAttempts ?? 0) + 1;
      const lockedUntil = attempts >= MAX_FAILED_ATTEMPTS ? now + LOCKOUT_MS : null;
      await ctx.db.patch(kasir._id, {
        failedAttempts: attempts,
        lockedUntil,
      });
      return { ok: false, error: "PIN Kasir salah!" };
    }

    const patchData = { failedAttempts: 0, lockedUntil: null };
    if (check.needsRehash) {
      patchData.pin = await hashPin(cleanPin);
    }
    await ctx.db.patch(kasir._id, patchData);

    const updated = await ctx.db.get(kasir._id);
    return await createSessionForAdmin(ctx, updated, "kecil");
  },
});

export const logout = mutation({
  args: { sessionToken: v.string() },
  handler: async (ctx, { sessionToken }) => {
    const cleanToken = String(sessionToken ?? "").trim();
    if (!cleanToken) return { ok: true };
    const tokenHash = await sha256Hex(cleanToken);
    const sessions = await ctx.db.query("sessions").collect();
    for (const s of sessions) {
      if (s.tokenHash === tokenHash) {
        await ctx.db.delete(s._id);
      }
    }
    return { ok: true };
  },
});

// ============================================================================
// BARANG MUTATIONS
// ============================================================================

export const seedBarang = mutation({
  args: {
    sessionToken: v.string(),
    items: v.array(
      v.object({
        nama: v.string(),
        kategori: v.string(),
        barcode: v.string(),
        stok: v.number(),
        hargaModal: v.number(),
        hargaJual: v.number(),
        satuan: v.string(),
      }),
    ),
  },
  handler: async (ctx, { sessionToken, items }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const existing = await ctx.db.query("barang").first();
    if (existing) return { ok: true, inserted: 0 };

    let inserted = 0;
    for (const item of items) {
      if (
        !item.nama.trim() ||
        !Number.isFinite(item.stok) ||
        item.stok < 0 ||
        !Number.isFinite(item.hargaModal) ||
        item.hargaModal < 0 ||
        !Number.isFinite(item.hargaJual) ||
        item.hargaJual < 0
      ) {
        continue;
      }
      await ctx.db.insert("barang", {
        nama: item.nama.trim(),
        kategori: item.kategori.trim() || "Lainnya",
        barcode: item.barcode.trim(),
        stok: Math.floor(item.stok),
        hargaModal: Math.round(item.hargaModal),
        hargaJual: Math.round(item.hargaJual),
        satuan: item.satuan.trim() || "pcs",
      });
      inserted += 1;
    }
    return { ok: true, inserted };
  },
});

export const saveBarang = mutation({
  args: {
    sessionToken: v.string(),
    id: v.optional(v.id("barang")),
    nama: v.string(),
    kategori: v.string(),
    barcode: v.string(),
    stok: v.number(),
    hargaModal: v.number(),
    hargaJual: v.number(),
    satuan: v.string(),
  },
  handler: async (ctx, args) => {
    await requireSession(ctx, args.sessionToken, ["utama"]);

    const nama = args.nama.trim();
    const kategori = args.kategori.trim() || "Lainnya";
    const barcode = args.barcode.trim();
    const satuan = args.satuan.trim() || "pcs";

    if (!nama || !barcode) {
      throw new Error("Nama barang dan barcode wajib diisi.");
    }
    if (!Number.isFinite(args.stok) || args.stok < 0) {
      throw new Error("Stok tidak boleh negatif.");
    }
    if (!Number.isFinite(args.hargaModal) || args.hargaModal < 0) {
      throw new Error("Harga modal tidak boleh negatif.");
    }
    if (!Number.isFinite(args.hargaJual) || args.hargaJual < 0) {
      throw new Error("Harga jual tidak boleh negatif.");
    }

    const data = {
      nama,
      kategori,
      barcode,
      stok: Math.floor(args.stok),
      hargaModal: Math.round(args.hargaModal),
      hargaJual: Math.round(args.hargaJual),
      satuan,
    };

    if (args.id) {
      const existing = await ctx.db.get(args.id);
      if (!existing) throw new Error("Barang tidak ditemukan.");
      await ctx.db.patch(args.id, data);
      return { ok: true, id: args.id };
    }

    const newId = await ctx.db.insert("barang", data);
    return { ok: true, id: newId };
  },
});

export const restockBarang = mutation({
  args: {
    sessionToken: v.string(),
    id: v.id("barang"),
    qty: v.number(),
  },
  handler: async (ctx, { sessionToken, id, qty }) => {
    const { session } = await requireSession(ctx, sessionToken, [
      "utama",
      "kecil",
    ]);

    if (!Number.isInteger(qty) || qty <= 0 || qty > 100000) {
      throw new Error("Jumlah restock harus bilangan bulat positif.");
    }

    const barang = await ctx.db.get(id);
    if (!barang) throw new Error("Barang tidak ditemukan.");

    const newStok = Number(barang.stok) + qty;
    await ctx.db.patch(id, { stok: newStok });

    const tanggal = formatTanggalSekarang();
    await ctx.db.insert("restock_history", {
      barangId: id,
      nama: barang.nama,
      qty,
      petugas: session.nama,
      tanggal,
      timestamp: Date.now(),
    });

    return { ok: true, newStok, nama: barang.nama, qty };
  },
});

export const deleteBarang = mutation({
  args: {
    sessionToken: v.string(),
    id: v.id("barang"),
  },
  handler: async (ctx, { sessionToken, id }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const existing = await ctx.db.get(id);
    if (!existing) throw new Error("Barang tidak ditemukan.");
    await ctx.db.delete(id);
    return { ok: true };
  },
});

export const deleteAllBarang = mutation({
  args: { sessionToken: v.string() },
  handler: async (ctx, { sessionToken }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const all = await ctx.db.query("barang").collect();
    for (const item of all) {
      await ctx.db.delete(item._id);
    }
    return { ok: true, deleted: all.length };
  },
});

// ============================================================================
// TRANSAKSI POS (Hitung ulang harga & laba serta cek stok ketat di server)
// ============================================================================

export const buatTransaksi = mutation({
  args: {
    sessionToken: v.string(),
    pembeli: v.string(),
    items: v.array(
      v.object({
        barangId: v.id("barang"),
        qty: v.number(),
      }),
    ),
    cashGiven: v.optional(v.number()),
  },
  handler: async (ctx, { sessionToken, pembeli, items, cashGiven }) => {
    const { session } = await requireSession(ctx, sessionToken, [
      "utama",
      "kecil",
    ]);

    if (!Array.isArray(items) || items.length === 0 || items.length > 200) {
      throw new Error("Keranjang transaksi tidak valid.");
    }

    // Gabungkan qty jika barang yang sama muncul lebih dari satu kali
    const qtyByBarangId = new Map();
    for (const entry of items) {
      if (!Number.isInteger(entry.qty) || entry.qty <= 0 || entry.qty > 10000) {
        throw new Error("Jumlah barang harus bilangan bulat positif.");
      }
      const prev = qtyByBarangId.get(entry.barangId) || 0;
      qtyByBarangId.set(entry.barangId, prev + entry.qty);
    }

    const resolvedItems = [];
    const stockUpdates = [];
    let total = 0;
    let totalModal = 0;

    for (const [barangId, qty] of qtyByBarangId.entries()) {
      const b = await ctx.db.get(barangId);
      if (!b) {
        throw new Error("Salah satu barang dalam transaksi tidak ditemukan.");
      }
      if (qty > Number(b.stok)) {
        throw new Error(
          `Stok "${b.nama}" tidak mencukupi (tersedia ${b.stok} ${b.satuan}).`,
        );
      }

      const hargaJual = Math.max(0, Math.round(Number(b.hargaJual)));
      const hargaModal = Math.max(0, Math.round(Number(b.hargaModal)));

      total += hargaJual * qty;
      totalModal += hargaModal * qty;

      resolvedItems.push({
        _id: b._id,
        barangId: b._id,
        nama: b.nama,
        qty,
        hargaJual,
        hargaModal,
      });

      stockUpdates.push({
        id: b._id,
        nextStok: Number(b.stok) - qty,
      });
    }

    if (cashGiven !== undefined) {
      if (!Number.isFinite(cashGiven) || cashGiven < total) {
        throw new Error("Uang tunai kurang dari total tagihan.");
      }
    }

    for (const upd of stockUpdates) {
      await ctx.db.patch(upd.id, { stok: upd.nextStok });
    }

    const laba = total - totalModal;
    const tanggal = formatTanggalSekarang();
    const timestamp = Date.now();
    const cleanPembeli = String(pembeli ?? "").trim() || "Kasir Umum";

    const trxId = await ctx.db.insert("transaksi", {
      kasir: session.nama,
      pembeli: cleanPembeli,
      items: resolvedItems,
      total,
      laba,
      tanggal,
      timestamp,
    });

    return {
      ok: true,
      id: trxId,
      kasir: session.nama,
      pembeli: cleanPembeli,
      items: resolvedItems.map((i) => ({
        _id: i._id,
        nama: i.nama,
        qty: i.qty,
        hargaJual: i.hargaJual,
      })),
      total,
      tanggal,
      timestamp,
    };
  },
});

export const updateTransaksi = mutation({
  args: {
    sessionToken: v.string(),
    id: v.id("transaksi"),
    pembeli: v.optional(v.string()),
    total: v.optional(v.number()),
    laba: v.optional(v.number()),
    tanggal: v.optional(v.string()),
  },
  handler: async (ctx, { sessionToken, id, ...data }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const existing = await ctx.db.get(id);
    if (!existing) throw new Error("Data transaksi tidak ditemukan.");

    const patch = {};
    if (data.pembeli !== undefined) {
      const clean = data.pembeli.trim();
      if (!clean) throw new Error("Nama pembeli tidak boleh kosong.");
      patch.pembeli = clean;
    }
    if (data.total !== undefined) {
      if (!Number.isFinite(data.total) || data.total < 0) {
        throw new Error("Total transaksi tidak valid.");
      }
      patch.total = Math.round(data.total);
    }
    if (data.laba !== undefined) {
      if (!Number.isFinite(data.laba)) {
        throw new Error("Nilai laba tidak valid.");
      }
      patch.laba = Math.round(data.laba);
    }
    if (data.tanggal !== undefined && data.tanggal.trim()) {
      patch.tanggal = data.tanggal.trim();
    }

    if (Object.keys(patch).length > 0) {
      await ctx.db.patch(id, patch);
    }
    return { ok: true };
  },
});

export const deleteTransaksi = mutation({
  args: {
    sessionToken: v.string(),
    id: v.id("transaksi"),
  },
  handler: async (ctx, { sessionToken, id }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const trx = await ctx.db.get(id);
    if (!trx) throw new Error("Data transaksi tidak ditemukan.");

    if (Array.isArray(trx.items)) {
      for (const item of trx.items) {
        const targetId = item._id || item.id || item.barangId;
        const qty = Number(item.qty);
        if (targetId && Number.isFinite(qty) && qty > 0) {
          const b = await ctx.db.get(targetId);
          if (b) {
            await ctx.db.patch(targetId, { stok: Number(b.stok) + qty });
          }
        }
      }
    }

    await ctx.db.delete(id);
    return { ok: true };
  },
});

// ============================================================================
// KEUANGAN (Biaya Operasional & Suntik Modal tersinkron lintas perangkat)
// ============================================================================

export const addKeuanganEntry = mutation({
  args: {
    sessionToken: v.string(),
    type: v.union(v.literal("EXPENSE"), v.literal("INJECTION")),
    desc: v.string(),
    amount: v.number(),
  },
  handler: async (ctx, { sessionToken, type, desc, amount }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const cleanDesc = desc.trim();
    if (!cleanDesc) throw new Error("Keterangan wajib diisi.");
    if (!Number.isFinite(amount) || amount <= 0) {
      throw new Error("Nominal harus lebih dari 0.");
    }

    const prefix = type === "EXPENSE" ? "Biaya: " : "Suntik Modal: ";
    const finalDesc =
      cleanDesc.startsWith("Biaya:") || cleanDesc.startsWith("Suntik Modal:")
        ? cleanDesc
        : prefix + cleanDesc;

    const id = await ctx.db.insert("keuangan", {
      type,
      desc: finalDesc,
      amount: Math.round(amount),
      tanggal: formatTanggalSekarang(),
      timestamp: Date.now(),
    });
    return { ok: true, id };
  },
});

export const updateKeuanganEntry = mutation({
  args: {
    sessionToken: v.string(),
    id: v.id("keuangan"),
    desc: v.string(),
    amount: v.number(),
  },
  handler: async (ctx, { sessionToken, id, desc, amount }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const existing = await ctx.db.get(id);
    if (!existing) throw new Error("Catatan keuangan tidak ditemukan.");
    const cleanDesc = desc.trim();
    if (!cleanDesc) throw new Error("Keterangan wajib diisi.");
    if (!Number.isFinite(amount) || amount <= 0) {
      throw new Error("Nominal harus lebih dari 0.");
    }

    const prefix = existing.type === "EXPENSE" ? "Biaya: " : "Suntik Modal: ";
    await ctx.db.patch(id, {
      desc: prefix + cleanDesc.replace(/^(Biaya:\s*|Suntik Modal:\s*)/i, ""),
      amount: Math.round(amount),
    });
    return { ok: true };
  },
});

export const deleteKeuanganEntry = mutation({
  args: {
    sessionToken: v.string(),
    id: v.id("keuangan"),
  },
  handler: async (ctx, { sessionToken, id }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const existing = await ctx.db.get(id);
    if (!existing) throw new Error("Catatan keuangan tidak ditemukan.");
    await ctx.db.delete(id);
    return { ok: true };
  },
});

// ============================================================================
// KELOLA ADMIN, AVATAR & PENGATURAN (Nota & WhatsApp)
// ============================================================================

export const saveAdmin = mutation({
  args: {
    sessionToken: v.string(),
    id: v.optional(v.id("admin")),
    nama: v.string(),
    pin: v.optional(v.string()),
    profileImage: v.optional(v.string()),
  },
  handler: async (ctx, { sessionToken, id, nama, pin, profileImage }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const cleanNama = nama.trim();
    if (!cleanNama) {
      throw new Error("Nama kasir wajib diisi.");
    }

    const validatedAvatar =
      profileImage !== undefined ? validateAvatarDataUrl(profileImage) : undefined;

    if (id) {
      const existing = await ctx.db.get(id);
      if (!existing || existing.role !== "Kasir") {
        throw new Error("Akun kasir tidak ditemukan.");
      }

      const patch = { nama: cleanNama };
      if (typeof pin === "string" && pin.trim().length > 0) {
        const cleanPin = pin.trim();
        if (cleanPin.length < 4) {
          throw new Error("PIN kasir minimal 4 karakter/angka.");
        }
        patch.pin = await hashPin(cleanPin);
        patch.failedAttempts = 0;
        patch.lockedUntil = null;
        await revokeAllSessionsForAdmin(ctx, id);
      }
      if (validatedAvatar !== undefined) {
        patch.profileImage = validatedAvatar;
      }

      await ctx.db.patch(id, patch);
      return { ok: true, id };
    }

    const cleanPin = String(pin ?? "").trim();
    if (cleanPin.length < 4) {
      throw new Error("PIN kasir minimal 4 karakter/angka.");
    }
    const hashedPin = await hashPin(cleanPin);

    const newId = await ctx.db.insert("admin", {
      nama: cleanNama,
      pin: hashedPin,
      role: "Kasir",
      failedAttempts: 0,
      lockedUntil: null,
      ...(validatedAvatar !== undefined ? { profileImage: validatedAvatar } : {}),
    });
    return { ok: true, id: newId };
  },
});

export const updateMainAdminPin = mutation({
  args: {
    sessionToken: v.string(),
    newPin: v.string(),
  },
  handler: async (ctx, { sessionToken, newPin }) => {
    const { session, adminDoc } = await requireSession(ctx, sessionToken, [
      "utama",
    ]);
    const cleanPin = String(newPin ?? "").trim();
    if (cleanPin.length < 6) {
      throw new Error("PIN baru Admin Utama minimal 6 karakter/angka.");
    }

    const hashedPin = await hashPin(cleanPin);
    await ctx.db.patch(adminDoc._id, {
      pin: hashedPin,
      failedAttempts: 0,
      lockedUntil: null,
    });

    // Cabut sesi Admin Utama lain selain perangkat yang sedang mengubah PIN
    await revokeAllSessionsForAdmin(ctx, adminDoc._id, session._id);
    return { ok: true };
  },
});

export const updateMyAvatar = mutation({
  args: {
    sessionToken: v.string(),
    profileImage: v.string(),
  },
  handler: async (ctx, { sessionToken, profileImage }) => {
    const { adminDoc } = await requireSession(ctx, sessionToken, [
      "utama",
      "kecil",
    ]);
    const validatedAvatar = validateAvatarDataUrl(profileImage);
    if (!validatedAvatar) {
      throw new Error("Foto profil tidak valid.");
    }
    await ctx.db.patch(adminDoc._id, { profileImage: validatedAvatar });
    return { ok: true };
  },
});

export const deleteAdmin = mutation({
  args: {
    sessionToken: v.string(),
    id: v.id("admin"),
  },
  handler: async (ctx, { sessionToken, id }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const target = await ctx.db.get(id);
    if (!target) throw new Error("Akun tidak ditemukan.");
    if (target.role === "utama") {
      throw new Error("Akun Admin Utama tidak dapat dihapus.");
    }

    await revokeAllSessionsForAdmin(ctx, id);
    await ctx.db.delete(id);
    return { ok: true };
  },
});

export const saveNotaSettings = mutation({
  args: {
    sessionToken: v.string(),
    title: v.string(),
    note: v.string(),
    footer: v.string(),
  },
  handler: async (ctx, { sessionToken, title, note, footer }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const value = {
      title: title.trim() || DEFAULT_NOTA_SETTINGS.title,
      note: note.trim(),
      footer: footer.trim() || DEFAULT_NOTA_SETTINGS.footer,
    };

    const settingsDocs = await ctx.db.query("settings").collect();
    const existing = settingsDocs.find((s) => s.key === "nota_settings");
    if (existing) {
      await ctx.db.patch(existing._id, { value, updatedAt: Date.now() });
    } else {
      await ctx.db.insert("settings", {
        key: "nota_settings",
        value,
        updatedAt: Date.now(),
      });
    }
    return { ok: true };
  },
});

export const saveWhatsAppConfig = mutation({
  args: {
    sessionToken: v.string(),
    phone: v.string(),
  },
  handler: async (ctx, { sessionToken, phone }) => {
    await requireSession(ctx, sessionToken, ["utama"]);
    const normalized = normalizeWhatsApp(phone);
    if (normalized.length < 9 || normalized.length > 15) {
      throw new Error("Nomor WhatsApp tidak valid.");
    }

    const settingsDocs = await ctx.db.query("settings").collect();
    const existing = settingsDocs.find((s) => s.key === "wa_config");
    if (existing) {
      await ctx.db.patch(existing._id, {
        value: normalized,
        updatedAt: Date.now(),
      });
    } else {
      await ctx.db.insert("settings", {
        key: "wa_config",
        value: normalized,
        updatedAt: Date.now(),
      });
    }
    return { ok: true, waNumber: normalized };
  },
});
