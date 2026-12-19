export type MemoryEntryKind = 'scan_decision' | 'trusted_domain' | 'blocked_domain' | 'note';

export interface SecurityMemoryEntry {
  id: string;
  kind: MemoryEntryKind;
  target: string;
  summary: string;
  decision?: string | null;
  source_scan_id?: string | null;
  created_at: string;
}

export interface MemoryStatusResponse {
  available: boolean;
  provider: 'geniffy';
  space_prefix: string;
  message: string;
}

export interface MemoryBriefingResponse {
  known: boolean;
  briefing: string;
  entries: SecurityMemoryEntry[];
}

export interface SaveMemoryPayload {
  user_id: string;
  kind: MemoryEntryKind;
  target: string;
  summary: string;
  decision?: string;
  source_scan_id?: string;
}
