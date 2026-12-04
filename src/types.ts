export interface FetchOpts {
  accept?: string;
  timeoutMs?: number;
  cacheTtl?: number;
}

export type FetchText = (url: string, opts?: FetchOpts) => Promise<string>;
