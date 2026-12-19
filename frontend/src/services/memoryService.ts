import api from './api';
import {
  MemoryBriefingResponse,
  MemoryStatusResponse,
  SaveMemoryPayload,
  SecurityMemoryEntry,
} from '../types/memory';

/**
 * Geniffy-ready frontend memory service.
 *
 * All Geniffy SDK calls and API key handling live strictly on the backend.
 * When backend memory endpoints (/api/v1/memory/*) are enabled, these helpers
 * connect directly without exposing credentials to the browser.
 */

export const getMemoryStatus = async (): Promise<MemoryStatusResponse> => {
  try {
    const response = await api.get<MemoryStatusResponse>('/memory/status');
    return response.data;
  } catch {
    return {
      available: false,
      provider: 'geniffy',
      space_prefix: 'user_',
      message:
        'Backend Geniffy memory endpoints are not enabled yet. Showing verified scan history from the backend database.',
    };
  }
};

export const getMemoryBriefing = async (
  userId: string,
  cue?: string
): Promise<MemoryBriefingResponse> => {
  const response = await api.get<MemoryBriefingResponse>('/memory/briefing', {
    params: { user_id: userId, cue },
  });
  return response.data;
};

export const saveSecurityMemory = async (
  payload: SaveMemoryPayload
): Promise<SecurityMemoryEntry> => {
  const response = await api.post<SecurityMemoryEntry>('/memory/entries', payload);
  return response.data;
};

export const forgetUserMemory = async (userId: string): Promise<void> => {
  await api.delete(`/memory/spaces/${encodeURIComponent(userId)}`);
};

export const askWhatDoYouRemember = async (
  userId: string,
  question?: string
): Promise<{ space: string; question: string; answer: string; known: boolean }> => {
  const response = await api.post<{
    space: string;
    question: string;
    answer: string;
    known: boolean;
  }>('/memory/ask', { user_id: userId, question });
  return response.data;
};

export const correctUserMemory = async (
  userId: string,
  memoryId: string,
  correctedText: string
): Promise<{ corrected: boolean; memory_id: string }> => {
  const response = await api.post<{ corrected: boolean; memory_id: string }>(
    '/memory/correct',
    {
      user_id: userId,
      memory_id: memoryId,
      corrected_text: correctedText,
    }
  );
  return response.data;
};
