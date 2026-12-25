import { query, mutation } from "./_generated/server";
import { v } from "convex/values";

export const getAll = query({
  handler: async (ctx) => {
    const barang = await ctx.db.query("barang").collect();
    const transaksi = await ctx.db.query("transaksi").order("desc").take(100);
    const admin = await ctx.db.query("admin").collect();
    return { barang, transaksi, admin };
  },
});

export const seedBarang = mutation({
  args: { items: v.array(v.any()) },
  handler: async (ctx, { items }) => {
    const existing = await ctx.db.query("barang").first();
    if (existing) return;
    for (const item of items) {
      await ctx.db.insert("barang", item);
    }
  },
});

export const saveBarang = mutation({
  args: {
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
    const { id, ...data } = args;
    if (id) {
      await ctx.db.patch(id, data);
    } else {
      await ctx.db.insert("barang", data);
    }
  },
});

export const deleteBarang = mutation({
  args: { id: v.id("barang") },
  handler: async (ctx, { id }) => {
    await ctx.db.delete(id);
  },
});

export const buatTransaksi = mutation({
  args: {
    kasir: v.string(),
    pembeli: v.string(),
    items: v.array(v.any()),
    total: v.number(),
    laba: v.number(),
    tanggal: v.string(),
  },
  handler: async (ctx, args) => {
    for (const item of args.items) {
      const targetId = item._id || item.id || item.barangId;
      if (targetId) {
        const b = await ctx.db.get(targetId);
        if (b) {
          await ctx.db.patch(targetId, { stok: Math.max(0, b.stok - item.qty) });
        }
      }
    }
    return await ctx.db.insert("transaksi", args);
  },
});

export const updateTransaksi = mutation({
  args: {
    id: v.id("transaksi"),
    pembeli: v.optional(v.string()),
    total: v.optional(v.number()),
    laba: v.optional(v.number()),
    tanggal: v.optional(v.string()),
  },
  handler: async (ctx, { id, ...data }) => {
    await ctx.db.patch(id, data);
  },
});

export const deleteTransaksi = mutation({
  args: { id: v.id("transaksi") },
  handler: async (ctx, { id }) => {
    const trx = await ctx.db.get(id);
    if (trx && Array.isArray(trx.items)) {
      for (const item of trx.items) {
        const targetId = item._id || item.id || item.barangId;
        if (targetId && item.qty) {
          const b = await ctx.db.get(targetId);
          if (b) {
            await ctx.db.patch(targetId, { stok: b.stok + item.qty });
          }
        }
      }
    }
    await ctx.db.delete(id);
  },
});

export const saveAdmin = mutation({
  args: {
    id: v.optional(v.id("admin")),
    nama: v.string(),
    pin: v.string(),
    role: v.string(),
    profileImage: v.optional(v.string()),
  },
  handler: async (ctx, args) => {
    const { id, ...data } = args;
    if (id) {
      await ctx.db.patch(id, data);
    } else {
      await ctx.db.insert("admin", data);
    }
  },
});

export const deleteAdmin = mutation({
  args: { id: v.id("admin") },
  handler: async (ctx, { id }) => {
    await ctx.db.delete(id);
  },
});
