// 유니온포스(asp.unionpos.co.kr) 일별 매출(카드·현금)을 직영점 관리의 일별 매출(js_daily_sales)로 가져온다.
// - 본사(로그인 세션)가 버튼으로 부르거나, 매일 새벽 예약 작업(pg_cron, key)이 부른다.
// - 유니온포스 아이디·비밀번호는 Supabase 비밀 값(UNIONPOS_ID, UNIONPOS_PW)에만 있고, 응답·기록에 절대 넣지 않는다.
// - 배달 매출은 포스에 따로 잡히지 않아 건드리지 않는다(직원·본사가 넣은 값 그대로).
import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (b: unknown, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json" } });
class Fail extends Error { constructor(public status: number, m: string) { super(m); } }
// deno-lint-ignore no-explicit-any
type Any = any;
const enc = new TextEncoder();
const sha256 = async (s: string) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)))].map((x) => x.toString(16).padStart(2, "0")).join("");
const kstDay = (off = 0) => new Date(Date.now() + 9 * 3600e3 + off * 86400e3).toISOString().slice(0, 10);
const isYm = (v: unknown) => typeof v === "string" && /^\d{4}-(0[1-9]|1[0-2])$/.test(v);

async function isAdmin(b: Any) {
  if (typeof b.session !== "string" || b.session.length !== 64) return false;
  const { data } = await db.from("js_sessions").select("expires_at").eq("token_hash", await sha256(b.session)).maybeSingle();
  return !!data && new Date(data.expires_at) > new Date();
}
async function isCron(b: Any) {
  if (typeof b.key !== "string" || b.key.length < 32) return false;
  const { data } = await db.from("js_config").select("value").eq("key", "pos_cron").maybeSingle();
  return !!data && data.value?.hash === await sha256(b.key);
}

const BASE = "https://asp.unionpos.co.kr";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36";
class Pos {
  jar = new Map<string, string>();
  cookie() { return [...this.jar].map(([k, v]) => `${k}=${v}`).join("; "); }
  keep(r: Response) {
    for (const c of r.headers.getSetCookie()) { const [kv] = c.split(";"); const i = kv.indexOf("="); if (i > 0) this.jar.set(kv.slice(0, i).trim(), kv.slice(i + 1).trim()); }
  }
  async req(path: string, method = "GET", body?: string) {
    let url = new URL(path, BASE).toString();
    for (let hop = 0; hop < 6; hop++) {
      if (!url.startsWith(BASE + "/")) throw new Fail(502, "유니온포스가 다른 주소로 보냈습니다.");
      const r = await fetch(url, { method, redirect: "manual", body: method === "GET" ? undefined : body,
        headers: { "User-Agent": UA, Cookie: this.cookie(), "X-Requested-With": "XMLHttpRequest", Referer: BASE + "/",
          ...(method === "GET" ? {} : { "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8" }) } });
      this.keep(r);
      const loc = r.headers.get("location");
      if (r.status >= 300 && r.status < 400 && loc) { url = new URL(loc, url).toString(); method = "GET"; body = undefined; await r.body?.cancel(); continue; }
      if (!r.ok) { await r.body?.cancel(); throw new Fail(502, `유니온포스 응답 오류 (${r.status})`); }
      return await r.text();
    }
    throw new Fail(502, "유니온포스 이동이 너무 많습니다.");
  }
  async login() {
    const id = Deno.env.get("UNIONPOS_ID"), pw = Deno.env.get("UNIONPOS_PW");
    if (!id || !pw) throw new Fail(500, "유니온포스 아이디·비밀번호가 서버 금고에 없습니다.");
    await this.req("/");
    const t = await this.req("/v2/loginCheck", "POST", new URLSearchParams({ userId: id, password: pw }).toString());
    let d: Any = {}; try { d = JSON.parse(t); } catch { /* */ }
    if (d.CODE !== "0") throw new Fail(502, "유니온포스 로그인 실패: " + String(d.MSG ?? "응답을 읽지 못함").slice(0, 120));
  }
  async select(code: string) {
    const data = { arrayStoreID: [code], arrayStoreNameOriginal: [code], arrayDBName: ["angelpos_rest_001"], FirstStoreName: code, StoreName: code };
    const t = await this.req("/selectArrayStore", "POST", new URLSearchParams({ DATA: JSON.stringify(data) }).toString());
    let d: Any = {}; try { d = JSON.parse(t); } catch { /* */ }
    if (d.CODE !== "0") throw new Fail(502, "유니온포스 매장 선택 실패: " + String(d.MSG ?? "").slice(0, 120));
  }
  // 일별 매출 화면에 들어 있는 날짜별 자료(salesRow)를 읽는다
  async days(code: string, from: string, to: string) {
    await this.select(code);
    const t = await this.req(`/v2/sales/period/day?startDate=${from}&endDate=${to}`);
    const out: { day: string; card: number; cash: number; other: number }[] = [];
    for (const m of t.matchAll(/var salesRow = \{([\s\S]*?)\};/g)) {
      const s = m[1];
      const num = (k: string) => { const x = s.match(new RegExp(`,${k} : parseFloat\\("(-?[\\d.]+)"\\)`)); return x ? Math.round(Number(x[1])) : 0; };
      const sc = s.match(/StoreCode : "(\d+)"/)?.[1], dt = s.match(/getDateShortWeek\("(\d{8})"\)/)?.[1];
      if (!dt || (sc && sc !== code)) continue;
      const card = num("CardAmt"), cash = num("CashAmt"), total = num("ReceiveAmt");
      out.push({ day: `${dt.slice(0, 4)}-${dt.slice(4, 6)}-${dt.slice(6, 8)}`, card, cash, other: total - card - cash });
    }
    return out;
  }
}

async function sync(from: string, to: string, by: string) {
  const stores = (await db.from("js_stores").select("id,brand,name,pos_code").not("pos_code", "is", null)).data ?? [];
  const result: Any = { at: new Date().toISOString(), by, from, to, ok: true, stores: [] as Any[] };
  try {
    if (!stores.length) throw new Fail(400, "포스와 연결된 매장이 없습니다.");
    const pos = new Pos();
    await pos.login();
    for (const s of stores) {
      try {
        const rows = await pos.days(s.pos_code, from, to);
        // 배달(delivery)은 넣지 않으므로, 이미 있는 날은 배달 값이 그대로 남는다
        const up = rows.filter((r) => r.card || r.cash).map((r) => ({ store_id: s.id, day: r.day, card: Math.max(0, r.card), cash: Math.max(0, r.cash), updated_at: new Date().toISOString() }));
        if (up.length) { const { error } = await db.from("js_daily_sales").upsert(up, { onConflict: "store_id,day" }); if (error) throw new Error(error.message); }
        result.stores.push({ name: `${s.brand ?? ""} ${s.name}`.trim(), days: up.length,
          card: up.reduce((a, r) => a + r.card, 0), cash: up.reduce((a, r) => a + r.cash, 0), other: rows.reduce((a, r) => a + Math.max(0, r.other), 0) });
      } catch (e) {
        result.ok = false;
        result.stores.push({ name: `${s.brand ?? ""} ${s.name}`.trim(), error: e instanceof Fail ? e.message : "가져오지 못했습니다." });
        console.error(e);
      }
    }
  } catch (e) {
    result.ok = false; result.error = e instanceof Fail ? e.message : "가져오지 못했습니다."; console.error(e);
  }
  await db.from("js_config").upsert({ key: "pos_sync", value: result });
  return result;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  if (req.method !== "POST") return json({ error: "POST 요청만 받습니다." }, 405);
  try {
    const b = await req.json();
    if (b.action === "cron") {
      if (!(await isCron(b))) throw new Fail(401, "허용되지 않은 요청입니다.");
      return json(await sync(kstDay(-7), kstDay(0), "자동"));
    }
    if (!(await isAdmin(b))) throw new Fail(401, "로그인이 필요합니다.");
    if (b.action === "status") {
      const [{ data: cfg }, { data: st }] = await Promise.all([
        db.from("js_config").select("value").eq("key", "pos_sync").maybeSingle(),
        db.from("js_stores").select("id,pos_code"),
      ]);
      return json({ last: cfg?.value ?? null, linked: (st ?? []).filter((s) => s.pos_code).map((s) => s.id) });
    }
    if (b.action === "sync") {
      let from = kstDay(-7), to = kstDay(0);
      if (isYm(b.ym)) {
        const [y, m] = b.ym.split("-").map(Number);
        from = `${b.ym}-01`;
        const last = new Date(Date.UTC(y, m, 0)).toISOString().slice(0, 10);
        to = last < kstDay(0) ? last : kstDay(0);
        if (from > to) throw new Fail(400, "아직 오지 않은 달입니다.");
      }
      return json(await sync(from, to, "본사"));
    }
    throw new Fail(400, "알 수 없는 요청입니다.");
  } catch (e) {
    if (e instanceof Fail) return json({ error: e.message }, e.status);
    console.error(e); return json({ error: "서버 오류가 발생했습니다." }, 500);
  }
});
