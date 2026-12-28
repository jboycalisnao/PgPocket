export interface ListResult<T = Record<string, any>> {
  page: number;
  perPage: number;
  totalItems: number;
  totalPages: number;
  items: T[];
}

export interface AuthResponse<T = Record<string, any>> {
  token: string;
  record: T;
}

export interface ListOptions {
  sort?: string;
  filter?: string;
  search?: string;
  expand?: string;
}

export interface RealtimeEvent<T = Record<string, any>> {
  action: 'create' | 'update' | 'delete';
  collection: string;
  record: T;
}

export interface BatchRequestItem {
  method: 'POST' | 'PATCH' | 'DELETE';
  url: string;
  body?: Record<string, any>;
}

export class PgPocketError extends Error {
  status: number;
  data: Record<string, any>;

  constructor(message: string, status: number, data: Record<string, any> = {}) {
    super(message);
    this.name = 'PgPocketError';
    this.status = status;
    this.data = data;
  }
}

export interface PgPocketOptions {
  storageKey?: string;
  persist?: boolean;
  apiKey?: string;
}

export class PgPocket {
  baseUrl: string;
  token: string = '';
  record: Record<string, any> | null = null;
  apiKey: string = '';
  private storageKey: string;
  private persist: boolean;

  constructor(baseUrl: string, options: PgPocketOptions = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.apiKey = options.apiKey ?? '';
    this.storageKey = options.storageKey ?? 'pgpocket_auth';
    this.persist = options.persist ?? !this.apiKey;
    this.loadFromStorage();
  }

  setApiKey(apiKey: string) {
    this.apiKey = apiKey;
  }

  private loadFromStorage() {
    if (!this.persist) return;
    try {
      const storage = (globalThis as any).localStorage;
      if (!storage) return;
      const raw = storage.getItem(this.storageKey);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.token === 'string') {
        this.token = parsed.token;
        this.record = parsed.record ?? null;
      }
    } catch {
      // Ignore storage errors in restricted environments
    }
  }

  private saveToStorage() {
    if (!this.persist) return;
    try {
      const storage = (globalThis as any).localStorage;
      if (!storage) return;
      if (this.token) {
        storage.setItem(this.storageKey, JSON.stringify({ token: this.token, record: this.record }));
      } else {
        storage.removeItem(this.storageKey);
      }
    } catch {
      // Ignore storage errors
    }
  }

  get isValid(): boolean {
    if (!this.token) return false;
    try {
      const parts = this.token.split('.');
      if (parts.length !== 3) return false;
      const payload = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')));
      if (typeof payload.exp === 'number') {
        return payload.exp * 1000 > Date.now();
      }
      return true;
    } catch {
      return false;
    }
  }

  setAuth(token: string, record: Record<string, any> | null = null) {
    this.token = token;
    this.record = record;
    this.saveToStorage();
  }

  clearAuth() {
    this.token = '';
    this.record = null;
    this.saveToStorage();
  }

  async send<T = any>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    const isBinary =
      init.body instanceof Blob ||
      init.body instanceof ArrayBuffer ||
      ArrayBuffer.isView(init.body) ||
      typeof init.body === 'undefined';

    if (!isBinary && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    if (this.token && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${this.token}`);
    }
    if (this.apiKey && !headers.has('X-API-Key')) {
      headers.set('X-API-Key', this.apiKey);
    }

    const res = await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    if (res.status === 204) return null as T;

    const text = await res.text();
    let data: any = {};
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
    return data as T;
  }

  health() {
    return this.send<{ code: number; message: string; engine: string; hasAdmins: boolean }>('/api/health');
  }

  collection<T = Record<string, any>>(name: string): RecordService<T> {
    return new RecordService<T>(this, name);
  }

  subscribe<T = Record<string, any>>(
    collections: string | string[],
    onEvent: (event: RealtimeEvent<T>) => void,
    onResync?: (info: { missed: number }) => void,
  ): () => void {
    const list = Array.isArray(collections) ? collections.join(',') : collections;
    const qs = new URLSearchParams();
    if (list) qs.set('collections', list);
    if (this.token) qs.set('token', this.token);
    const query = qs.toString();
    const url = `${this.baseUrl}/api/realtime${query ? `?${query}` : ''}`;
    const es = new EventSource(url);
    es.addEventListener('pgpocket', (e: MessageEvent) => {
      onEvent(JSON.parse(e.data));
    });
    if (onResync) {
      es.addEventListener('resync', (e: MessageEvent) => {
        onResync(JSON.parse(e.data));
      });
    }
    return () => es.close();
  }

  batch(requests: BatchRequestItem[]) {
    return this.send<Array<{ status: number; body?: any; error?: string }>>('/api/batch', {
      method: 'POST',
      body: JSON.stringify({ requests }),
    });
  }
}

export class RecordService<T = Record<string, any>> {
  constructor(private client: PgPocket, private name: string) {}

  private get base(): string {
    return `/api/collections/${encodeURIComponent(this.name)}`;
  }

  getList(page = 1, perPage = 30, opts: ListOptions = {}): Promise<ListResult<T>> {
    const qs = new URLSearchParams({
      page: String(page),
      perPage: String(perPage),
    });
    if (opts.sort) qs.set('sort', opts.sort);
    if (opts.filter) qs.set('filter', opts.filter);
    if (opts.search) qs.set('search', opts.search);
    if (opts.expand) qs.set('expand', opts.expand);
    return this.client.send<ListResult<T>>(`${this.base}/records?${qs.toString()}`);
  }

  async getFullList(opts: ListOptions & { batchSize?: number } = {}): Promise<T[]> {
    const batchSize = Math.max(1, Math.min(500, opts.batchSize ?? 500));
    const items: T[] = [];
    let page = 1;
    while (true) {
      const res = await this.getList(page, batchSize, opts);
      items.push(...res.items);
      if (page >= res.totalPages || res.items.length === 0) break;
      page += 1;
    }
    return items;
  }

  getOne(id: string, opts: { expand?: string } = {}): Promise<T> {
    const qs = opts.expand ? `?expand=${encodeURIComponent(opts.expand)}` : '';
    return this.client.send<T>(`${this.base}/records/${encodeURIComponent(id)}${qs}`);
  }

  create(body: Partial<T> & Record<string, any>): Promise<T> {
    return this.client.send<T>(`${this.base}/records`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  update(id: string, body: Partial<T> & Record<string, any>): Promise<T> {
    return this.client.send<T>(`${this.base}/records/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  }

  delete(id: string): Promise<{ deleted: boolean }> {
    return this.client.send<{ deleted: boolean }>(`${this.base}/records/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  async authWithPassword(identity: string, password: string): Promise<AuthResponse<T>> {
    const res = await this.client.send<AuthResponse<T>>(`${this.base}/auth-with-password`, {
      method: 'POST',
      body: JSON.stringify({ identity, password }),
    });
    this.client.setAuth(res.token, res.record as Record<string, any>);
    return res;
  }

  async authRefresh(): Promise<AuthResponse<T>> {
    const res = await this.client.send<AuthResponse<T>>(`${this.base}/auth-refresh`, {
      method: 'POST',
    });
    this.client.setAuth(res.token, res.record as Record<string, any>);
    return res;
  }

  async authRevoke(): Promise<null> {
    await this.client.send(`${this.base}/auth-revoke`, {
      method: 'POST',
    });
    this.client.clearAuth();
    return null;
  }

  listAuthMethods(): Promise<{
    password: { enabled: boolean };
    oauth2: { enabled: boolean; providers: Array<{ name: string; displayName: string; authUrl: string }> };
  }> {
    return this.client.send(`${this.base}/auth-methods`);
  }

  getOAuth2Url(provider: string, redirectTo?: string): string {
    const qs = redirectTo ? `?redirect_to=${encodeURIComponent(redirectTo)}` : '';
    return `${this.client.baseUrl}${this.base}/oauth2/${encodeURIComponent(provider)}${qs}`;
  }

  async authWithOAuth2Code(
    provider: string,
    code: string,
    redirectUri: string,
  ): Promise<AuthResponse<T>> {
    const res = await this.client.send<AuthResponse<T>>(`${this.base}/auth-with-oauth2`, {
      method: 'POST',
      body: JSON.stringify({ provider, code, redirectUri }),
    });
    this.client.setAuth(res.token, res.record as Record<string, any>);
    return res;
  }

  requestVerification(email: string): Promise<null> {
    return this.client.send(`${this.base}/request-verification`, {
      method: 'POST',
      body: JSON.stringify({ email }),
    });
  }

  confirmVerification(token: string): Promise<null> {
    return this.client.send(`${this.base}/confirm-verification`, {
      method: 'POST',
      body: JSON.stringify({ token }),
    });
  }

  requestPasswordReset(email: string): Promise<null> {
    return this.client.send(`${this.base}/request-password-reset`, {
      method: 'POST',
      body: JSON.stringify({ email }),
    });
  }

  confirmPasswordReset(token: string, password: string, passwordConfirm: string): Promise<null> {
    return this.client.send(`${this.base}/confirm-password-reset`, {
      method: 'POST',
      body: JSON.stringify({ token, password, passwordConfirm }),
    });
  }

  requestEmailChange(newEmail: string): Promise<null> {
    return this.client.send(`${this.base}/request-email-change`, {
      method: 'POST',
      body: JSON.stringify({ newEmail }),
    });
  }

  confirmEmailChange(token: string, password: string): Promise<null> {
    return this.client.send(`${this.base}/confirm-email-change`, {
      method: 'POST',
      body: JSON.stringify({ token, password }),
    });
  }

  uploadFile(
    recordId: string,
    filename: string,
    file: Blob | ArrayBuffer | Uint8Array,
  ): Promise<{ filename: string; size: number; storage: string }> {
    return this.client.send(
      `/api/files/${encodeURIComponent(this.name)}/${encodeURIComponent(recordId)}/${encodeURIComponent(filename)}`,
      { method: 'POST', body: file as BodyInit },
    );
  }

  deleteFile(recordId: string, filename: string): Promise<null> {
    return this.client.send(
      `/api/files/${encodeURIComponent(this.name)}/${encodeURIComponent(recordId)}/${encodeURIComponent(filename)}`,
      { method: 'DELETE' },
    );
  }

  getFileUrl(recordId: string, filename: string, includeToken = true): string {
    const tok =
      includeToken && this.client.token
        ? `?token=${encodeURIComponent(this.client.token)}`
        : '';
    return `${this.client.baseUrl}/api/files/${encodeURIComponent(this.name)}/${encodeURIComponent(recordId)}/${encodeURIComponent(filename)}${tok}`;
  }
}

export default PgPocket;
