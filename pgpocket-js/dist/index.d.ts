interface ListResult<T = Record<string, any>> {
    page: number;
    perPage: number;
    totalItems: number;
    totalPages: number;
    items: T[];
}
interface AuthResponse<T = Record<string, any>> {
    token: string;
    record: T;
}
interface ListOptions {
    sort?: string;
    filter?: string;
    search?: string;
    expand?: string;
}
interface RealtimeEvent<T = Record<string, any>> {
    action: 'create' | 'update' | 'delete';
    collection: string;
    record: T;
}
interface BatchRequestItem {
    method: 'POST' | 'PATCH' | 'DELETE';
    url: string;
    body?: Record<string, any>;
}
declare class PgPocketError extends Error {
    status: number;
    data: Record<string, any>;
    constructor(message: string, status: number, data?: Record<string, any>);
}
interface PgPocketOptions {
    storageKey?: string;
    persist?: boolean;
    apiKey?: string;
}
declare class PgPocket {
    baseUrl: string;
    token: string;
    record: Record<string, any> | null;
    apiKey: string;
    private storageKey;
    private persist;
    constructor(baseUrl: string, options?: PgPocketOptions);
    setApiKey(apiKey: string): void;
    private loadFromStorage;
    private saveToStorage;
    get isValid(): boolean;
    setAuth(token: string, record?: Record<string, any> | null): void;
    clearAuth(): void;
    send<T = any>(path: string, init?: RequestInit): Promise<T>;
    health(): Promise<{
        code: number;
        message: string;
        engine: string;
        hasAdmins: boolean;
    }>;
    collection<T = Record<string, any>>(name: string): RecordService<T>;
    subscribe<T = Record<string, any>>(collections: string | string[], onEvent: (event: RealtimeEvent<T>) => void, onResync?: (info: {
        missed: number;
    }) => void): () => void;
    batch(requests: BatchRequestItem[]): Promise<{
        status: number;
        body?: any;
        error?: string;
    }[]>;
}
declare class RecordService<T = Record<string, any>> {
    private client;
    private name;
    constructor(client: PgPocket, name: string);
    private get base();
    getList(page?: number, perPage?: number, opts?: ListOptions): Promise<ListResult<T>>;
    getFullList(opts?: ListOptions & {
        batchSize?: number;
    }): Promise<T[]>;
    getOne(id: string, opts?: {
        expand?: string;
    }): Promise<T>;
    create(body: Partial<T> & Record<string, any>): Promise<T>;
    update(id: string, body: Partial<T> & Record<string, any>): Promise<T>;
    delete(id: string): Promise<{
        deleted: boolean;
    }>;
    authWithPassword(identity: string, password: string): Promise<AuthResponse<T>>;
    authRefresh(): Promise<AuthResponse<T>>;
    authRevoke(): Promise<null>;
    listAuthMethods(): Promise<{
        password: {
            enabled: boolean;
        };
        oauth2: {
            enabled: boolean;
            providers: Array<{
                name: string;
                displayName: string;
                authUrl: string;
            }>;
        };
    }>;
    getOAuth2Url(provider: string, redirectTo?: string): string;
    authWithOAuth2Code(provider: string, code: string, redirectUri: string): Promise<AuthResponse<T>>;
    requestVerification(email: string): Promise<null>;
    confirmVerification(token: string): Promise<null>;
    requestPasswordReset(email: string): Promise<null>;
    confirmPasswordReset(token: string, password: string, passwordConfirm: string): Promise<null>;
    requestEmailChange(newEmail: string): Promise<null>;
    confirmEmailChange(token: string, password: string): Promise<null>;
    uploadFile(recordId: string, filename: string, file: Blob | ArrayBuffer | Uint8Array): Promise<{
        filename: string;
        size: number;
        storage: string;
    }>;
    deleteFile(recordId: string, filename: string): Promise<null>;
    getFileUrl(recordId: string, filename: string, includeToken?: boolean): string;
}

export { type AuthResponse, type BatchRequestItem, type ListOptions, type ListResult, PgPocket, PgPocketError, type PgPocketOptions, type RealtimeEvent, RecordService, PgPocket as default };
