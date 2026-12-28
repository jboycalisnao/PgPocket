"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  PgPocket: () => PgPocket,
  PgPocketError: () => PgPocketError,
  RecordService: () => RecordService,
  default: () => index_default
});
module.exports = __toCommonJS(index_exports);
var PgPocketError = class extends Error {
  status;
  data;
  constructor(message, status, data = {}) {
    super(message);
    this.name = "PgPocketError";
    this.status = status;
    this.data = data;
  }
};
var PgPocket = class {
  baseUrl;
  token = "";
  record = null;
  apiKey = "";
  storageKey;
  persist;
  constructor(baseUrl, options = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.apiKey = options.apiKey ?? "";
    this.storageKey = options.storageKey ?? "pgpocket_auth";
    this.persist = options.persist ?? !this.apiKey;
    this.loadFromStorage();
  }
  setApiKey(apiKey) {
    this.apiKey = apiKey;
  }
  loadFromStorage() {
    if (!this.persist) return;
    try {
      const storage = globalThis.localStorage;
      if (!storage) return;
      const raw = storage.getItem(this.storageKey);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.token === "string") {
        this.token = parsed.token;
        this.record = parsed.record ?? null;
      }
    } catch {
    }
  }
  saveToStorage() {
    if (!this.persist) return;
    try {
      const storage = globalThis.localStorage;
      if (!storage) return;
      if (this.token) {
        storage.setItem(this.storageKey, JSON.stringify({ token: this.token, record: this.record }));
      } else {
        storage.removeItem(this.storageKey);
      }
    } catch {
    }
  }
  get isValid() {
    if (!this.token) return false;
    try {
      const parts = this.token.split(".");
      if (parts.length !== 3) return false;
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
      if (typeof payload.exp === "number") {
        return payload.exp * 1e3 > Date.now();
      }
      return true;
    } catch {
      return false;
    }
  }
  setAuth(token, record = null) {
    this.token = token;
    this.record = record;
    this.saveToStorage();
  }
  clearAuth() {
    this.token = "";
    this.record = null;
    this.saveToStorage();
  }
  async send(path, init = {}) {
    const headers = new Headers(init.headers);
    const isBinary = init.body instanceof Blob || init.body instanceof ArrayBuffer || ArrayBuffer.isView(init.body) || typeof init.body === "undefined";
    if (!isBinary && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (this.token && !headers.has("Authorization")) {
      headers.set("Authorization", `Bearer ${this.token}`);
    }
    if (this.apiKey && !headers.has("X-API-Key")) {
      headers.set("X-API-Key", this.apiKey);
    }
    const res = await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    if (res.status === 204) return null;
    const text = await res.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { message: text };
      }
    }
    if (!res.ok) {
      throw new PgPocketError(data.error || data.message || `HTTP ${res.status}`, res.status, data);
    }
    return data;
  }
  health() {
    return this.send("/api/health");
  }
  collection(name) {
    return new RecordService(this, name);
  }
  subscribe(collections, onEvent, onResync) {
    const list = Array.isArray(collections) ? collections.join(",") : collections;
    const qs = new URLSearchParams();
    if (list) qs.set("collections", list);
    if (this.token) qs.set("token", this.token);
    const query = qs.toString();
    const url = `${this.baseUrl}/api/realtime${query ? `?${query}` : ""}`;
    const es = new EventSource(url);
    es.addEventListener("pgpocket", (e) => {
      onEvent(JSON.parse(e.data));
    });
    if (onResync) {
      es.addEventListener("resync", (e) => {
        onResync(JSON.parse(e.data));
      });
    }
    return () => es.close();
  }
  batch(requests) {
    return this.send("/api/batch", {
      method: "POST",
      body: JSON.stringify({ requests })
    });
  }
};
var RecordService = class {
  constructor(client, name) {
    this.client = client;
    this.name = name;
  }
  client;
  name;
  get base() {
    return `/api/collections/${encodeURIComponent(this.name)}`;
  }
  getList(page = 1, perPage = 30, opts = {}) {
    const qs = new URLSearchParams({
      page: String(page),
      perPage: String(perPage)
    });
    if (opts.sort) qs.set("sort", opts.sort);
    if (opts.filter) qs.set("filter", opts.filter);
    if (opts.search) qs.set("search", opts.search);
    if (opts.expand) qs.set("expand", opts.expand);
    return this.client.send(`${this.base}/records?${qs.toString()}`);
  }
  async getFullList(opts = {}) {
    const batchSize = Math.max(1, Math.min(500, opts.batchSize ?? 500));
    const items = [];
    let page = 1;
    while (true) {
      const res = await this.getList(page, batchSize, opts);
      items.push(...res.items);
      if (page >= res.totalPages || res.items.length === 0) break;
      page += 1;
    }
    return items;
  }
  getOne(id, opts = {}) {
    const qs = opts.expand ? `?expand=${encodeURIComponent(opts.expand)}` : "";
    return this.client.send(`${this.base}/records/${encodeURIComponent(id)}${qs}`);
  }
  create(body) {
    return this.client.send(`${this.base}/records`, {
      method: "POST",
      body: JSON.stringify(body)
    });
  }
  update(id, body) {
    return this.client.send(`${this.base}/records/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(body)
    });
  }
  delete(id) {
    return this.client.send(`${this.base}/records/${encodeURIComponent(id)}`, {
      method: "DELETE"
    });
  }
  async authWithPassword(identity, password) {
    const res = await this.client.send(`${this.base}/auth-with-password`, {
      method: "POST",
      body: JSON.stringify({ identity, password })
    });
    this.client.setAuth(res.token, res.record);
    return res;
  }
  async authRefresh() {
    const res = await this.client.send(`${this.base}/auth-refresh`, {
      method: "POST"
    });
    this.client.setAuth(res.token, res.record);
    return res;
  }
  async authRevoke() {
    await this.client.send(`${this.base}/auth-revoke`, {
      method: "POST"
    });
    this.client.clearAuth();
    return null;
  }
  listAuthMethods() {
    return this.client.send(`${this.base}/auth-methods`);
  }
  getOAuth2Url(provider, redirectTo) {
    const qs = redirectTo ? `?redirect_to=${encodeURIComponent(redirectTo)}` : "";
    return `${this.client.baseUrl}${this.base}/oauth2/${encodeURIComponent(provider)}${qs}`;
  }
  async authWithOAuth2Code(provider, code, redirectUri) {
    const res = await this.client.send(`${this.base}/auth-with-oauth2`, {
      method: "POST",
      body: JSON.stringify({ provider, code, redirectUri })
    });
    this.client.setAuth(res.token, res.record);
    return res;
  }
  requestVerification(email) {
    return this.client.send(`${this.base}/request-verification`, {
      method: "POST",
      body: JSON.stringify({ email })
    });
  }
  confirmVerification(token) {
    return this.client.send(`${this.base}/confirm-verification`, {
      method: "POST",
      body: JSON.stringify({ token })
    });
  }
  requestPasswordReset(email) {
    return this.client.send(`${this.base}/request-password-reset`, {
      method: "POST",
      body: JSON.stringify({ email })
    });
  }
  confirmPasswordReset(token, password, passwordConfirm) {
    return this.client.send(`${this.base}/confirm-password-reset`, {
      method: "POST",
      body: JSON.stringify({ token, password, passwordConfirm })
    });
  }
  requestEmailChange(newEmail) {
    return this.client.send(`${this.base}/request-email-change`, {
      method: "POST",
      body: JSON.stringify({ newEmail })
    });
  }
  confirmEmailChange(token, password) {
    return this.client.send(`${this.base}/confirm-email-change`, {
      method: "POST",
      body: JSON.stringify({ token, password })
    });
  }
  uploadFile(recordId, filename, file) {
    return this.client.send(
      `/api/files/${encodeURIComponent(this.name)}/${encodeURIComponent(recordId)}/${encodeURIComponent(filename)}`,
      { method: "POST", body: file }
    );
  }
  deleteFile(recordId, filename) {
    return this.client.send(
      `/api/files/${encodeURIComponent(this.name)}/${encodeURIComponent(recordId)}/${encodeURIComponent(filename)}`,
      { method: "DELETE" }
    );
  }
  getFileUrl(recordId, filename, includeToken = true) {
    const tok = includeToken && this.client.token ? `?token=${encodeURIComponent(this.client.token)}` : "";
    return `${this.client.baseUrl}/api/files/${encodeURIComponent(this.name)}/${encodeURIComponent(recordId)}/${encodeURIComponent(filename)}${tok}`;
  }
};
var index_default = PgPocket;
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  PgPocket,
  PgPocketError,
  RecordService
});
