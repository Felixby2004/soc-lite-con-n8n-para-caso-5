import { http } from './client';

export interface ChatTurn {
  role: 'user' | 'assistant';
  content: string;
}

export interface ChatReply {
  reply: string;
}

export function sendChatMessage(messages: ChatTurn[]): Promise<ChatReply> {
  return http.post<ChatReply>('/chat', { messages }, { skipErrorToast: true });
}
